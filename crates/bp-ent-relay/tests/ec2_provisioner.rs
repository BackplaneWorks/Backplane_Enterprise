//! Integration and security tests for `Ec2VmProvisioner`, cloud-init CSR
//! rendering, SigV4 signing, and guardrail reconciliation.

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bp_ent_core::crypto::sha256;
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{AuthKind, Error, Role, TenantId};
use bp_ent_relay::ec2_provisioner::sigv4_authorization;
use bp_ent_relay::{
    migrator, reconcile_once, router_with_state, AllowAll, BoatCa, Ec2Config, Ec2Transport,
    Ec2VmProvisioner, GuardConfig, GuardJob, InMemoryUsageMeterSink, RelayState, SigV4Input,
    VmProvisioner,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

fn test_cfg() -> Ec2Config {
    Ec2Config {
        aws_region: "us-east-1".into(),
        ami_id: "ami-0123456789abcdef0".into(),
        instance_type: "c7g.xlarge".into(),
        subnet_id: "subnet-0123456789abcdef0".into(),
        security_group_id: "sg-0123456789abcdef0".into(),
        relay_mtls_url: "wss://enterprise.backplaneworks.com:8443/v1/relay/boat/connect".into(),
        relay_mtls_api_url: "https://enterprise.backplaneworks.com:8443".into(),
        relay_api_url: "https://enterprise.backplaneworks.com".into(),
        volume_gb: 60,
        instance_profile: Some("bp-managed-vm-profile".into()),
        assign_public_ip: false,
        kicad_version: "11.0.2".into(),
    }
}

#[derive(Default)]
struct MockTransport {
    calls: Mutex<Vec<Vec<(String, String)>>>,
    responses: Mutex<VecDeque<bp_ent_core::Result<String>>>,
}

impl MockTransport {
    fn push_ok(&self, xml: impl Into<String>) {
        self.responses.lock().unwrap().push_back(Ok(xml.into()));
    }

    fn push_err(&self, err: Error) {
        self.responses.lock().unwrap().push_back(Err(err));
    }

    fn take_calls(&self) -> Vec<Vec<(String, String)>> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl Ec2Transport for MockTransport {
    async fn call(&self, params: Vec<(String, String)>) -> bp_ent_core::Result<String> {
        self.calls.lock().unwrap().push(params);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(Error::internal(anyhow::anyhow!("unexpected EC2 call"))))
    }
}

fn param_val<'a>(call: &'a [(String, String)], key: &str) -> Option<&'a str> {
    call.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// The EC2 Query API names its list parameters in the singular (`BlockDeviceMapping.N`, `TagSpecification.N`), unlike
/// the SDK shapes. A name it does not know fails the whole launch with `UnknownParameter`, which a fake transport
/// never shows: the live server answered every Wake with 502 over `BlockDeviceMappings`. The names here were each
/// accepted by a real `RunInstances` with `DryRun=true`.
fn assert_run_instances_params_are_ec2_query_names(run: &[(String, String)]) {
    const KNOWN: &[&str] = &[
        "Action",
        "ImageId",
        "InstanceType",
        "MinCount",
        "MaxCount",
        "ClientToken",
        "NetworkInterface",
        "MetadataOptions",
        "BlockDeviceMapping",
        "UserData",
        "TagSpecification",
        "IamInstanceProfile",
    ];
    for (key, _) in run {
        let head = key.split('.').next().unwrap_or_default();
        assert!(KNOWN.contains(&head), "RunInstances parameter {key} is not an EC2 Query API name");
    }
}

fn describe_xml(items: &[(&str, &str, TenantId, Uuid)], next_token: Option<&str>) -> String {
    let mut instances = String::new();
    for (id, state, tenant, vm) in items {
        instances.push_str(&format!(
            "<item>\
               <instanceId>{id}</instanceId>\
               <instanceState><name>{state}</name></instanceState>\
               <tagSet>\
                 <item><key>backplane:managed</key><value>true</value></item>\
                 <item><key>backplane:tenant_id</key><value>{tenant}</value></item>\
                 <item><key>backplane:vm_id</key><value>{vm}</value></item>\
               </tagSet>\
             </item>"
        ));
    }
    let nt = next_token
        .map(|t| format!("<nextToken>{t}</nextToken>"))
        .unwrap_or_default();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <DescribeInstancesResponse xmlns=\"http://ec2.amazonaws.com/doc/2016-11-15/\">\
           <reservationSet><item><instancesSet>{instances}</instancesSet></item></reservationSet>\
           {nt}\
         </DescribeInstancesResponse>"
    )
}

#[test]
fn config_validation_and_sigv4_signature() {
    let mut bad = test_cfg();
    bad.relay_api_url = "https://example.com\nENROLLMENT_TOKEN=evil".into();
    assert!(bad.validate().is_err(), "control chars / newlines must be rejected");

    let mut bad_http = test_cfg();
    bad_http.relay_mtls_url = "ws://example.com:8443/v1/relay/boat/connect".into();
    assert!(bad_http.validate().is_err(), "non-wss relay URL must be rejected");

    let mut bad_ami = test_cfg();
    bad_ami.ami_id = "ami-123;rm -rf /".into();
    assert!(bad_ami.validate().is_err());

    let auth = sigv4_authorization(
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        &SigV4Input {
            method: "POST",
            path: "/",
            query: "",
            headers: &[
                ("content-type", "application/x-www-form-urlencoded; charset=utf-8"),
                ("host", "ec2.us-east-1.amazonaws.com"),
                ("x-amz-date", "20261201T070000Z"),
            ],
            payload: b"Action=DescribeInstances&Version=2016-11-15",
            region: "us-east-1",
            service: "ec2",
            amz_date: "20261201T070000Z",
        },
    );
    assert!(auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261201/us-east-1/ec2/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature="
    ));
    let sig_hex = auth.rsplit("Signature=").next().unwrap();
    assert_eq!(sig_hex.len(), 64);
    assert!(sig_hex.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[tokio::test]
async fn ec2_provisioner_launches_hardened_vm_resumes_stopped_and_enforces_tenant_isolation() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant_a = tdb.tenant("acme-a").await;
    let tenant_b = tdb.tenant("acme-b").await;
    let _user_a = tdb.user(tenant_a, Role::OrgAdmin).await;
    let vm_a = Uuid::new_v4();
    let vm_b = Uuid::new_v4();

    for (t, vm) in [(tenant_a, vm_a), (tenant_b, vm_b)] {
        let mut tx = tdb.app_ctx().db.tenant_tx(t).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'cad-vm', 'stopped')")
            .bind(vm)
            .bind(t.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    let transport = Arc::new(MockTransport::default());
    let prov = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        test_cfg(),
        transport.clone(),
    )
    .unwrap();

    // 1. Fresh VM: DescribeInstances returns empty -> mints single-use token -> RunInstances.
    transport.push_ok(describe_xml(&[], None));
    transport.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0aaa111</instanceId></item></instancesSet></RunInstancesResponse>");
    prov.start_vm(tenant_a, vm_a).await.unwrap();

    let calls = transport.take_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(param_val(&calls[0], "Action"), Some("DescribeInstances"));
    assert_eq!(param_val(&calls[0], "Filter.2.Value.1"), Some(tenant_a.to_string().as_str()));
    assert_eq!(param_val(&calls[0], "Filter.3.Value.1"), Some(vm_a.to_string().as_str()));

    let run = &calls[1];
    assert_eq!(param_val(run, "Action"), Some("RunInstances"));
    assert_eq!(param_val(run, "NetworkInterface.1.AssociatePublicIpAddress"), Some("false"));
    assert_eq!(param_val(run, "MetadataOptions.HttpTokens"), Some("required"));
    assert_eq!(param_val(run, "MetadataOptions.HttpPutResponseHopLimit"), Some("1"));
    assert_eq!(param_val(run, "BlockDeviceMapping.1.Ebs.Encrypted"), Some("true"));
    assert_run_instances_params_are_ec2_query_names(run);
    assert_eq!(param_val(run, "IamInstanceProfile.Name"), Some("bp-managed-vm-profile"));

    let ud_b64 = param_val(run, "UserData").unwrap();
    let ud = String::from_utf8(B64.decode(ud_b64).unwrap()).unwrap();
    assert!(!ud.contains("${"), "no unsubstituted placeholders: {ud}");
    assert!(ud.contains("RELAY_MTLS_API_URL=https://enterprise.backplaneworks.com:8443"));
    assert!(ud.contains("boat-relay-agent, enroll"));
    assert!(ud.contains("\nhostname: \"cad-vm\"\n"), "the machine is named after its Cloud Hub: {ud}");
    assert_eq!(bp_ent_relay::vm_hostname("Helmut's CAD box #2 ", vm_a), "helmut-s-cad-box-2");
    assert_eq!(bp_ent_relay::vm_hostname("  ", vm_a), format!("cloud-hub-{}", &vm_a.simple().to_string()[..8]));
    assert!(bp_ent_relay::vm_hostname(&"x".repeat(200), vm_a).len() <= 63);
    assert_eq!(bp_ent_relay::vm_hostname("a\nruncmd: [x]", vm_a), "a-runcmd-x");
    assert!(!ud.contains("PRIVATE KEY"), "never bake static private keys in cloud-init");

    // Extract enrollment token from UserData and confirm DB holds only its SHA-256 hash.
    let tok_line = ud.lines().find(|l| l.contains("ENROLLMENT_TOKEN=")).unwrap();
    let raw_tok = tok_line.trim().strip_prefix("ENROLLMENT_TOKEN=").unwrap();
    assert!(raw_tok.starts_with("bpe_enroll_"));
    let row_vm: Option<Uuid> = sqlx::query_scalar(
        "SELECT vm_id FROM boat_enrollment_tokens WHERE tenant_id = $1 AND token_hash = $2 AND used_at IS NULL",
    )
    .bind(tenant_a.0)
    .bind(sha256(raw_tok.as_bytes()).as_slice())
    .fetch_optional(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(row_vm, Some(vm_a));

    // 2. Stopped instance: calls StartInstances (preserves EBS home), NOT RunInstances.
    transport.push_ok(describe_xml(&[("i-0aaa111", "stopped", tenant_a, vm_a)], None));
    // Before it starts, its user data is replaced with one carrying a fresh
    // single-use enrollment token: after a stop longer than its certificate's
    // 24 hours the VM has nothing left to renew with.
    transport.push_ok("<ModifyInstanceAttributeResponse/>");
    transport.push_ok("<StartInstancesResponse/>");
    prov.start_vm(tenant_a, vm_a).await.unwrap();
    let calls = transport.take_calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(param_val(&calls[1], "Action"), Some("ModifyInstanceAttribute"));
    assert_eq!(param_val(&calls[1], "InstanceId"), Some("i-0aaa111"));
    let resume_ud = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(param_val(&calls[1], "UserData.Value").unwrap())
            .unwrap(),
    )
    .unwrap();
    let resume_tok = resume_ud
        .lines()
        .find_map(|l| l.trim().strip_prefix("ENROLLMENT_TOKEN="))
        .expect("resume user data carries an enrollment token")
        .to_string();
    assert_ne!(resume_tok, raw_tok, "a resume gets its own token");
    let resume_row: Option<(Uuid, bool)> = sqlx::query_as(
        "SELECT vm_id, used_at IS NULL AND expires_at > now() FROM boat_enrollment_tokens \
         WHERE tenant_id = $1 AND token_hash = $2",
    )
    .bind(tenant_a.0)
    .bind(sha256(resume_tok.as_bytes()).as_slice())
    .fetch_optional(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(resume_row, Some((vm_a, true)));
    assert_eq!(param_val(&calls[2], "Action"), Some("StartInstances"));
    assert_eq!(param_val(&calls[2], "InstanceId.1"), Some("i-0aaa111"));

    // 3. Running instance: idempotent (DescribeInstances only).
    transport.push_ok(describe_xml(&[("i-0aaa111", "running", tenant_a, vm_a)], None));
    prov.start_vm(tenant_a, vm_a).await.unwrap();
    let calls = transport.take_calls();
    assert_eq!(calls.len(), 1);

    // 4. Stopping instance: returns 409 Conflict.
    transport.push_ok(describe_xml(&[("i-0aaa111", "stopping", tenant_a, vm_a)], None));
    let err = prov.start_vm(tenant_a, vm_a).await.unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
    let _ = transport.take_calls();

    // 5. Tenant B stop filters strictly on tenant_b and ignores tenant_a's instance.
    transport.push_ok(describe_xml(&[], None));
    prov.stop_vm(tenant_b, vm_a).await.unwrap();
    let calls = transport.take_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(param_val(&calls[0], "Filter.2.Value.1"), Some(tenant_b.to_string().as_str()));

    // 6. list_running_all paginates NextToken and reconciles orphan EC2 instance.
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant_a).await.unwrap();
        sqlx::query("UPDATE boat_vms SET state = 'running', started_at = now() WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_a.0)
            .bind(vm_a)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let orphan_vm = Uuid::new_v4();
    transport.push_ok(describe_xml(&[("i-0aaa111", "running", tenant_a, vm_a)], Some("page2")));
    transport.push_ok(describe_xml(&[("i-0orphan9", "running", tenant_a, orphan_vm)], None));
    // Reconciler calls stop_vm for the orphan VM: describe -> stop.
    transport.push_ok(describe_xml(&[("i-0orphan9", "running", tenant_a, orphan_vm)], None));
    transport.push_ok("<StopInstancesResponse/>");

    let job = GuardJob {
        db: tdb.app_ctx().db.clone(),
        provisioner: Arc::new(prov),
        sink: Arc::new(InMemoryUsageMeterSink::default()),
        gate: Arc::new(AllowAll),
        cfg: GuardConfig::default(),
        registry: None,
    };
    let report = reconcile_once(&job).await.unwrap();
    assert_eq!(report.orphans_stopped, 1);

    let calls = transport.take_calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(param_val(&calls[1], "NextToken"), Some("page2"));
    assert_eq!(param_val(&calls[3], "Action"), Some("StopInstances"));
    assert_eq!(param_val(&calls[3], "InstanceId.1"), Some("i-0orphan9"));

    // 7. terminate_vm is strictly scoped to (tenant_id, vm_id).
    let prov = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        test_cfg(),
        transport.clone(),
    )
    .unwrap();
    transport.push_ok(describe_xml(&[("i-0aaa111", "stopped", tenant_a, vm_a)], None));
    transport.push_ok("<TerminateInstancesResponse/>");
    prov.terminate_vm(tenant_a, vm_a).await.unwrap();
    let calls = transport.take_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(param_val(&calls[1], "Action"), Some("TerminateInstances"));
    assert_eq!(param_val(&calls[1], "InstanceId.1"), Some("i-0aaa111"));
}

#[tokio::test]
async fn http_wake_with_ec2_provisioner_does_not_deadlock_and_retries_idempotently() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("wake-co").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let tok = tdb.token(&admin, AuthKind::UserToken).await;

    let transport = Arc::new(MockTransport::default());
    let prov = Arc::new(
        Ec2VmProvisioner::with_transport(
            tdb.app_ctx().db.clone(),
            tdb.app_ctx().cipher.clone(),
            test_cfg(),
            transport.clone(),
        )
        .unwrap(),
    );
    let ca = Arc::new(BoatCa::generate_ephemeral("Test CA").unwrap());
    let mut state = RelayState::with_ca(tdb.app_ctx(), ca);
    state.provisioner = prov;
    let app = router_with_state(state);

    // Create VM via HTTP.
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/vms")
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"remote-hub-1","kicadVersion":"0.0.1-nope","region":"eu-west-9"}"#))
        .unwrap();
    let create_resp = app.clone().oneshot(create_req).await.unwrap();
    assert_eq!(create_resp.status(), StatusCode::OK);
    let create_bytes = axum::body::to_bytes(create_resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let vm_json: serde_json::Value = serde_json::from_slice(&create_bytes).unwrap();
    let vm_id = Uuid::parse_str(vm_json["id"].as_str().unwrap()).unwrap();
    // What the machine will be is the server's to say: the image's KiCad and the launch region, whatever was asked.
    assert_eq!((vm_json["kicadVersion"].as_str(), vm_json["region"].as_str()), (Some("11.0.2"), Some("us-east-1")), "{vm_json}");

    // A server that launches its machines hands nobody a machine's identity: with a device
    // certificate or an enrollment token an admin could dial in as someone's Cloud Hub and be
    // sent the vault secrets given to it.
    for (path, body) in [("cert", "{}"), ("enroll", "")] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/vms/{vm_id}/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT, "/{path} on a server that launches machines");
        let text = String::from_utf8(axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
        assert!(!text.contains("PRIVATE KEY") && !text.contains("bpe_enroll_"), "nothing of an identity in the refusal: {text}");
    }
    let (certs, tokens): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM boat_device_certs WHERE vm_id = $1), (SELECT count(*) FROM boat_enrollment_tokens WHERE vm_id = $1)",
    )
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!((certs, tokens), (0, 0), "and none was made");

    // 1. First wake: DescribeInstances returns empty, RunInstances simulates lost network response.
    // Bounded 5s timeout proves wake_vm (FOR NO KEY UPDATE) does not self-deadlock against
    // boat_enrollment_tokens FK KEY SHARE on the provisioner's second DB connection.
    transport.push_ok(describe_xml(&[], None));
    transport.push_err(Error::upstream(anyhow::anyhow!("simulated lost RunInstances reply")));

    let wake1 = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/vms/{vm_id}/wake"))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();
    let resp1 = tokio::time::timeout(Duration::from_secs(5), app.clone().oneshot(wake1))
        .await
        .expect("wake_vm must not deadlock with Ec2VmProvisioner")
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::BAD_GATEWAY);

    // 2. Retry wake: DescribeInstances still empty, RunInstances succeeds using the EXACT same
    // ClientToken and UserData (enrollment token), and mints no duplicate DB token row.
    transport.push_ok(describe_xml(&[], None));
    transport.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0retry1</instanceId></item></instancesSet></RunInstancesResponse>");

    let wake2 = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/vms/{vm_id}/wake"))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();
    let resp2 = tokio::time::timeout(Duration::from_secs(5), app.clone().oneshot(wake2))
        .await
        .expect("retry wake_vm must not deadlock")
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = axum::body::to_bytes(resp2.into_body(), 1 << 20).await.unwrap();
    let vm_after: serde_json::Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(vm_after["state"], "running");

    let calls = transport.take_calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(param_val(&calls[1], "Action"), Some("RunInstances"));
    assert_eq!(param_val(&calls[3], "Action"), Some("RunInstances"));
    assert_eq!(
        param_val(&calls[1], "ClientToken"),
        param_val(&calls[3], "ClientToken"),
        "retry must reuse the exact same ClientToken"
    );
    assert_eq!(
        param_val(&calls[1], "UserData"),
        param_val(&calls[3], "UserData"),
        "retry must reuse the exact same UserData / enrollment token"
    );

    let tok_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boat_enrollment_tokens WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(tok_count, 1, "retry must not mint a duplicate enrollment token");
}

#[tokio::test]
async fn ec2_retry_across_provisioner_restart_reuses_client_token_and_userdata() {
    use sqlx::Row;

    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("failover-co").await;
    let vm_id = Uuid::new_v4();
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'remote-hub-fo', 'stopped')")
            .bind(vm_id)
            .bind(tenant.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Instance 1 experiences an ambiguous network error on RunInstances and exits/crashes.
    let transport1 = Arc::new(MockTransport::default());
    transport1.push_ok(describe_xml(&[], None));
    transport1.push_err(Error::upstream(anyhow::anyhow!("connection reset after RunInstances")));
    let prov1 = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        test_cfg(),
        transport1.clone(),
    )
    .unwrap();
    let err = prov1.start_vm(tenant, vm_id).await.unwrap_err();
    assert!(matches!(err, Error::Upstream(_)), "expected upstream error, got {err:?}");
    let calls1 = transport1.take_calls();
    assert_eq!(calls1.len(), 2);
    assert_eq!(param_val(&calls1[1], "Action"), Some("RunInstances"));
    drop(prov1);

    // Persisted launch attempt must exist and hold only sealed ciphertext (never plaintext token).
    let attempt_row = sqlx::query(
        "SELECT client_token, enrollment_token_enc FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .expect("pending launch attempt must be persisted across restart");
    let persisted_ct: Uuid = attempt_row.get("client_token");
    let sealed_blob: Vec<u8> = attempt_row.get("enrollment_token_enc");
    assert!(sealed_blob.starts_with(b"BPE1"), "enrollment token must be EnvelopeCipher-sealed");
    assert!(
        !sealed_blob.windows(b"bpe_enroll_".len()).any(|w| w == b"bpe_enroll_"),
        "sealed launch attempt must never contain plaintext enrollment token"
    );

    // Brand-new provisioner instance after restart, with DescribeInstances still empty.
    let transport2 = Arc::new(MockTransport::default());
    transport2.push_ok(describe_xml(&[], None));
    transport2.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0failover</instanceId></item></instancesSet></RunInstancesResponse>");
    let prov2 = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        test_cfg(),
        transport2.clone(),
    )
    .unwrap();
    prov2.start_vm(tenant, vm_id).await.unwrap();

    let calls2 = transport2.take_calls();
    assert_eq!(calls2.len(), 2);
    assert_eq!(param_val(&calls2[0], "Action"), Some("DescribeInstances"));
    assert_eq!(param_val(&calls2[1], "Action"), Some("RunInstances"));
    assert_eq!(
        param_val(&calls2[1], "ClientToken"),
        Some(persisted_ct.to_string().as_str()),
        "new provisioner must reuse the persisted ClientToken"
    );
    assert_eq!(
        param_val(&calls1[1], "ClientToken"),
        param_val(&calls2[1], "ClientToken"),
        "RunInstances ClientToken must match across process restart"
    );
    assert_eq!(
        param_val(&calls1[1], "UserData"),
        param_val(&calls2[1], "UserData"),
        "RunInstances UserData must match across process restart"
    );

    let tok_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boat_enrollment_tokens WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(tok_count, 1, "failover retry must not mint a duplicate enrollment token");

    // Accepted instance_id must stay persisted until durable reconciliation (so a crash
    // before wake_vm commits running cannot trigger a duplicate RunInstances).
    let stored_instance_id: Option<String> = sqlx::query_scalar(
        "SELECT instance_id FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_optional(tdb.admin_pool())
    .await
    .unwrap()
    .flatten();
    assert_eq!(
        stored_instance_id.as_deref(),
        Some("i-0failover"),
        "accepted instance_id must stay persisted until durable state reconciliation"
    );
    drop(prov2);

    // Simulated wake_vm crash/rollback after RunInstances succeeded, with tag-filtered
    // DescribeInstances still empty: prov3 reconciles by InstanceId and MUST NOT relaunch.
    let transport3 = Arc::new(MockTransport::default());
    transport3.push_ok(describe_xml(&[], None));
    transport3.push_ok(describe_xml(&[("i-0failover", "pending", tenant, vm_id)], None));
    let prov3 = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        test_cfg(),
        transport3.clone(),
    )
    .unwrap();
    prov3.start_vm(tenant, vm_id).await.unwrap();
    let calls3 = transport3.take_calls();
    assert_eq!(calls3.len(), 2);
    assert_eq!(param_val(&calls3[0], "Action"), Some("DescribeInstances"));
    assert_eq!(param_val(&calls3[1], "Action"), Some("DescribeInstances"));
    assert_eq!(param_val(&calls3[1], "InstanceId.1"), Some("i-0failover"));

    // Once tag-filtered DescribeInstances converges on running, the attempt row is cleared.
    transport3.push_ok(describe_xml(&[("i-0failover", "running", tenant, vm_id)], None));
    prov3.start_vm(tenant, vm_id).await.unwrap();
    let _ = transport3.take_calls();
    let after_reconcile: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(after_reconcile, 0, "reconciling against existing EC2 instance must clear pending attempt");

    // Terminated outcome on a persisted instance_id clears it and allows a fresh launch.
    transport3.push_ok(describe_xml(&[], None));
    transport3.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0dead99</instanceId></item></instancesSet></RunInstancesResponse>");
    prov3.start_vm(tenant, vm_id).await.unwrap();
    let _ = transport3.take_calls();
    transport3.push_ok(describe_xml(&[], None));
    transport3.push_ok(describe_xml(&[("i-0dead99", "terminated", tenant, vm_id)], None));
    transport3.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0reborn</instanceId></item></instancesSet></RunInstancesResponse>");
    prov3.start_vm(tenant, vm_id).await.unwrap();
    let calls_reborn = transport3.take_calls();
    assert_eq!(calls_reborn.len(), 3);
    assert_eq!(param_val(&calls_reborn[2], "Action"), Some("RunInstances"));

    // Clean up attempt cleanly on stop, then test fail-closed behavior when an unconfirmed
    // attempt's enrollment token has expired OR already been consumed.
    transport3.push_ok(describe_xml(&[], None));
    transport3.push_ok(describe_xml(&[("i-0reborn", "running", tenant, vm_id)], None));
    transport3.push_ok("<StopInstancesResponse/>");
    prov3.stop_vm(tenant, vm_id).await.unwrap();
    let _ = transport3.take_calls();

    // Unconfirmed expired token must refuse relaunch instead of minting a fresh token.
    let vm_expired = Uuid::new_v4();
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'remote-hub-exp', 'stopped')")
            .bind(vm_expired)
            .bind(tenant.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    transport3.push_ok(describe_xml(&[], None));
    transport3.push_err(Error::upstream(anyhow::anyhow!("lost reply")));
    let _ = prov3.start_vm(tenant, vm_expired).await.unwrap_err();
    let _ = transport3.take_calls();

    sqlx::query(
        "UPDATE boat_vm_launch_attempts SET token_expires_at = now() - interval '1 minute' WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_expired)
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    transport3.push_ok(describe_xml(&[], None));
    let expired_err = prov3.start_vm(tenant, vm_expired).await.unwrap_err();
    assert!(matches!(expired_err, Error::Conflict(_)), "expired unconfirmed attempt must fail closed, got {expired_err:?}");
    assert_eq!(transport3.take_calls().len(), 1, "expired unconfirmed attempt must not call RunInstances");

    // A Stop while the instance is still pending is refused by EC2: the person hears that the
    // machine is still starting (a conflict), not that something upstream broke.
    transport3.push_ok(describe_xml(&[("i-0reborn", "pending", tenant, vm_id)], None));
    transport3.push_err(Error::upstream(anyhow::anyhow!(
        "EC2 API error: IncorrectInstanceState: Instance 'i-0reborn' cannot be stopped as it has never reached the 'running' state."
    )));
    let early = prov3.stop_vm(tenant, vm_id).await.unwrap_err();
    assert!(matches!(&early, Error::Conflict(m) if m.contains("still starting")), "got {early:?}");
    let _ = transport3.take_calls();

    // ...but it must not hold the VM forever: with the token expired and EC2 showing no
    // instance, Stop finds nothing to tear down, clears the attempt, and a Wake launches anew.
    transport3.push_ok(describe_xml(&[], None));
    prov3.stop_vm(tenant, vm_expired).await.expect("stop settles an expired attempt that launched nothing");
    let stop_calls = transport3.take_calls();
    assert_eq!(stop_calls.len(), 1, "nothing to stop: only the describe");
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_expired)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(left, 0, "the settled attempt is cleared");
    transport3.push_ok(describe_xml(&[], None));
    transport3.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0again</instanceId></item></instancesSet></RunInstancesResponse>");
    prov3.start_vm(tenant, vm_expired).await.expect("a wake after the settled attempt launches");
    let again = transport3.take_calls();
    assert_eq!(param_val(&again[again.len() - 1], "Action"), Some("RunInstances"));

    // Unconfirmed already-consumed enrollment token must also refuse relaunch.
    let vm_used = Uuid::new_v4();
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'remote-hub-used', 'stopped')")
            .bind(vm_used)
            .bind(tenant.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    transport3.push_ok(describe_xml(&[], None));
    transport3.push_err(Error::upstream(anyhow::anyhow!("lost reply")));
    let _ = prov3.start_vm(tenant, vm_used).await.unwrap_err();
    let _ = transport3.take_calls();

    sqlx::query(
        "UPDATE boat_enrollment_tokens SET used_at = now() WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_used)
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    transport3.push_ok(describe_xml(&[], None));
    let used_err = prov3.start_vm(tenant, vm_used).await.unwrap_err();
    assert!(matches!(used_err, Error::Conflict(_)), "consumed unconfirmed attempt must fail closed, got {used_err:?}");
    assert_eq!(transport3.take_calls().len(), 1, "consumed unconfirmed attempt must not call RunInstances");
}

#[tokio::test]
async fn stop_and_terminate_refuse_to_clear_ambiguous_launch_attempts() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("teardown-co").await;
    let transport = Arc::new(MockTransport::default());
    let prov = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        test_cfg(),
        transport.clone(),
    )
    .unwrap();

    // Case A: lost RunInstances reply leaves instance_id IS NULL while tag Describe is empty.
    let vm_unconfirmed = Uuid::new_v4();
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'vm-unconfirmed', 'stopped')")
            .bind(vm_unconfirmed)
            .bind(tenant.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    transport.push_ok(describe_xml(&[], None));
    transport.push_err(Error::upstream(anyhow::anyhow!("timeout on RunInstances")));
    let _ = prov.start_vm(tenant, vm_unconfirmed).await.unwrap_err();
    let _ = transport.take_calls();

    transport.push_ok(describe_xml(&[], None));
    let stop_err = prov.stop_vm(tenant, vm_unconfirmed).await.unwrap_err();
    assert!(matches!(stop_err, Error::Conflict(_)), "expected Conflict, got {stop_err:?}");
    assert_eq!(transport.take_calls().len(), 1);

    transport.push_ok(describe_xml(&[], None));
    let term_err = prov.terminate_vm(tenant, vm_unconfirmed).await.unwrap_err();
    assert!(matches!(term_err, Error::Conflict(_)), "expected Conflict, got {term_err:?}");
    assert_eq!(transport.take_calls().len(), 1);

    let count_a: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_unconfirmed)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(count_a, 1, "ambiguous unconfirmed attempt must stay persisted after failed stop/terminate");

    // Case B: accepted instance_id = i-0ghost, tag Describe empty, and by-ID Describe returns None.
    let vm_ghost = Uuid::new_v4();
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'vm-ghost', 'stopped')")
            .bind(vm_ghost)
            .bind(tenant.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    transport.push_ok(describe_xml(&[], None));
    transport.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0ghost</instanceId></item></instancesSet></RunInstancesResponse>");
    prov.start_vm(tenant, vm_ghost).await.unwrap();
    let _ = transport.take_calls();

    transport.push_ok(describe_xml(&[], None));
    transport.push_ok(describe_xml(&[], None));
    let stop_ghost = prov.stop_vm(tenant, vm_ghost).await.unwrap_err();
    assert!(matches!(stop_ghost, Error::Conflict(_)), "expected Conflict, got {stop_ghost:?}");
    assert_eq!(transport.take_calls().len(), 2);

    transport.push_ok(describe_xml(&[], None));
    transport.push_ok(describe_xml(&[], None));
    let term_ghost = prov.terminate_vm(tenant, vm_ghost).await.unwrap_err();
    assert!(matches!(term_ghost, Error::Conflict(_)), "expected Conflict, got {term_ghost:?}");
    assert_eq!(transport.take_calls().len(), 2);

    let count_b: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_ghost)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(count_b, 1, "attempt with unresolved instance_id must stay persisted");

    // Case C: once by-ID Describe returns the running instance, terminate_vm terminates it and clears the attempt.
    transport.push_ok(describe_xml(&[], None));
    transport.push_ok(describe_xml(&[("i-0ghost", "running", tenant, vm_ghost)], None));
    transport.push_ok("<TerminateInstancesResponse/>");
    prov.terminate_vm(tenant, vm_ghost).await.unwrap();
    let term_calls = transport.take_calls();
    assert_eq!(term_calls.len(), 3);
    assert_eq!(param_val(&term_calls[2], "Action"), Some("TerminateInstances"));
    assert_eq!(param_val(&term_calls[2], "InstanceId.1"), Some("i-0ghost"));

    let count_c: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant.0)
    .bind(vm_ghost)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(count_c, 0, "confirmed termination clears persisted launch attempt");
}

#[tokio::test]
async fn public_address_is_given_only_when_configured() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("acme-pub").await;
    let vm = Uuid::new_v4();
    let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
    sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'cad-vm', 'stopped')")
        .bind(vm)
        .bind(tenant.0)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let transport = Arc::new(MockTransport::default());
    let prov = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        Ec2Config { assign_public_ip: true, ..test_cfg() },
        transport.clone(),
    )
    .unwrap();
    transport.push_ok(describe_xml(&[], None));
    transport.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0pub111</instanceId></item></instancesSet></RunInstancesResponse>");
    prov.start_vm(tenant, vm).await.unwrap();
    let calls = transport.take_calls();
    let run = &calls[1];
    assert_eq!(param_val(run, "NetworkInterface.1.AssociatePublicIpAddress"), Some("true"));
    // Everything else about the launch is as hardened as without it.
    assert_eq!(param_val(run, "NetworkInterface.1.SecurityGroupId.1"), Some(test_cfg().security_group_id.as_str()));
    assert_eq!(param_val(run, "MetadataOptions.HttpTokens"), Some("required"));
    assert_eq!(param_val(run, "MetadataOptions.HttpPutResponseHopLimit"), Some("1"));
    assert_eq!(param_val(run, "BlockDeviceMapping.1.Ebs.Encrypted"), Some("true"));
    tdb.cleanup().await;
}

/// EC2 answering a launch with a refusal launched nothing: the attempt is dropped so the
/// next Wake starts clean, and the refusals a person can act on are said in plain words.
#[tokio::test]
async fn a_launch_ec2_refuses_leaves_nothing_behind_and_says_why() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("refused-co").await;
    let transport = Arc::new(MockTransport::default());
    let prov = Ec2VmProvisioner::with_transport(
        tdb.app_ctx().db.clone(),
        tdb.app_ctx().cipher.clone(),
        test_cfg(),
        transport.clone(),
    )
    .unwrap();
    let vm = Uuid::new_v4();
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'refused-hub', 'stopped')")
            .bind(vm)
            .bind(tenant.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let attempts = || {
        let pool = tdb.admin_pool().clone();
        async move {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2")
                .bind(tenant.0)
                .bind(vm)
                .fetch_one(&pool)
                .await
                .unwrap();
            n
        }
    };
    let refuse = |detail: &str| Error::upstream(anyhow::anyhow!("EC2 API error: {detail}"));

    for (detail, says) in [
        ("InsufficientInstanceCapacity: We currently do not have sufficient m7i.2xlarge capacity in the Availability Zone you requested.", "no machine of this size free"),
        ("VcpuLimitExceeded: You have requested more vCPU capacity than your current vCPU limit of 64 allows.", "limit of running machines"),
    ] {
        transport.push_ok(describe_xml(&[], None));
        transport.push_err(refuse(detail));
        let err = prov.start_vm(tenant, vm).await.unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m.contains(says)), "{detail} → {err:?}");
        assert_eq!(attempts().await, 0, "nothing was launched: no attempt is kept ({detail})");
        let _ = transport.take_calls();
    }

    // Any other refusal EC2 names keeps its own error, and still leaves no attempt behind.
    transport.push_ok(describe_xml(&[], None));
    transport.push_err(refuse("UnknownParameter: The parameter BlockDeviceMappings is not recognized"));
    assert!(matches!(prov.start_vm(tenant, vm).await.unwrap_err(), Error::Upstream(_)));
    assert_eq!(attempts().await, 0);
    let _ = transport.take_calls();

    // A fault on EC2's side, a bare HTTP failure and a reply that never came may have launched: the attempt stays.
    for cause in ["EC2 API error: InternalError: An internal error has occurred", "EC2 API error: HTTP 503 Service Unavailable", "lost reply"] {
        transport.push_ok(describe_xml(&[], None));
        transport.push_err(Error::upstream(anyhow::anyhow!("{cause}")));
        assert!(matches!(prov.start_vm(tenant, vm).await.unwrap_err(), Error::Upstream(_)), "{cause}");
        assert_eq!(attempts().await, 1, "an unconfirmed launch keeps its attempt ({cause})");
        let _ = transport.take_calls();
    }

    // And the Wake after a refusal launches.
    sqlx::query("DELETE FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2").bind(tenant.0).bind(vm).execute(tdb.admin_pool()).await.unwrap();
    transport.push_ok(describe_xml(&[], None));
    transport.push_err(refuse("InsufficientInstanceCapacity: none"));
    let _ = prov.start_vm(tenant, vm).await.unwrap_err();
    let _ = transport.take_calls();
    transport.push_ok(describe_xml(&[], None));
    transport.push_ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0second</instanceId></item></instancesSet></RunInstancesResponse>");
    prov.start_vm(tenant, vm).await.expect("the next wake launches");
    let calls = transport.take_calls();
    assert_eq!(param_val(&calls[calls.len() - 1], "Action"), Some("RunInstances"));
    tdb.cleanup().await;
}
