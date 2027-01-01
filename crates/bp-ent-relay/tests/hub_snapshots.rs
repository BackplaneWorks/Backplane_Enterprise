//! Backups of Cloud Hub disks: what is launched, tagged, refused and retired.

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{Error, TenantId};
use bp_ent_relay::hub_snapshots::RetireSweep;
use bp_ent_relay::{
    migrator, router_with_state, BoatCa, Ec2Config, Ec2Transport, Ec2VmProvisioner, LocalMockProvisioner, RelayState, VmProvisioner,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const BASE_IMAGE: &str = "ami-0123456789abcdef0";
const RESTORE_IMAGE: &str = "ami-0fedcba9876543210";

type Call = Vec<(String, String)>;

#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<Call>>,
    replies: Mutex<VecDeque<bp_ent_core::Result<String>>>,
}

impl Fake {
    fn reply(&self, xml: impl Into<String>) {
        self.replies.lock().unwrap().push_back(Ok(xml.into()));
    }
    fn fail(&self, e: Error) {
        self.replies.lock().unwrap().push_back(Err(e));
    }
    fn calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

#[async_trait]
impl Ec2Transport for Fake {
    async fn call(&self, params: Call) -> bp_ent_core::Result<String> {
        self.calls.lock().unwrap().push(params);
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(Error::internal(anyhow::anyhow!("unexpected EC2 call"))))
    }
}

fn get<'a>(call: &'a Call, key: &str) -> Option<&'a str> {
    call.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn actions(calls: &[Call]) -> Vec<&str> {
    calls.iter().filter_map(|c| get(c, "Action")).collect()
}

const NO_INSTANCES: &str = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>";
const LAUNCHED: &str =
    "<RunInstancesResponse><instancesSet><item><instanceId>i-0aaa111</instanceId></item></instancesSet></RunInstancesResponse>";

fn tagged(set: &str, id_field: &str, items: &[(&str, Uuid, Uuid, bool)], next: &str) -> String {
    let items: String = items
        .iter()
        .map(|(id, t, v, retired)| {
            let retired = if *retired { "<item><key>backplane:retired</key><value>1</value></item>" } else { "" };
            format!(
                "<item><{id_field}>{id}</{id_field}><tagSet><item><key>backplane:managed</key><value>true</value></item>\
                 <item><key>backplane:tenant_id</key><value>{t}</value></item>\
                 <item><key>backplane:vm_id</key><value>{v}</value></item>\
                 <item><key>backplane:assignment_gen</key><value>0</value></item>{retired}</tagSet></item>"
            )
        })
        .collect();
    format!("<R><{set}>{items}</{set}><nextToken>{next}</nextToken></R>")
}

fn instances(items: &[(Uuid, Uuid, &str)]) -> String {
    let items: String = items
        .iter()
        .map(|(t, v, state)| {
            format!(
                "<item><instanceId>i-0aaa111</instanceId><instanceState><name>{state}</name></instanceState><tagSet>\
                 <item><key>backplane:tenant_id</key><value>{t}</value></item>\
                 <item><key>backplane:vm_id</key><value>{v}</value></item></tagSet></item>"
            )
        })
        .collect();
    format!("<R><reservationSet><item><instancesSet>{items}</instancesSet></item></reservationSet></R>")
}

fn cfg() -> Ec2Config {
    Ec2Config {
        aws_region: "us-east-1".into(),
        ami_id: BASE_IMAGE.into(),
        instance_type: "t3.large".into(),
        subnet_id: "subnet-0123456789abcdef0".into(),
        security_group_id: "sg-0123456789abcdef0".into(),
        relay_mtls_url: "wss://relay.example.com:8443/v1/relay/boat/connect".into(),
        relay_mtls_api_url: "https://relay.example.com:8443".into(),
        relay_api_url: "https://relay.example.com".into(),
        volume_gb: 60,
        instance_profile: None,
        assign_public_ip: true,
        kicad_version: "10.0.1".into(),
    }
}

fn provisioner(tdb: &TestDb, fake: &Arc<Fake>, backups: bool) -> Ec2VmProvisioner {
    Ec2VmProvisioner::with_transport(tdb.app_ctx().db.clone(), tdb.app_ctx().cipher.clone(), cfg(), fake.clone())
        .unwrap()
        .with_disk_backups(backups)
}

async fn hub(tdb: &TestDb, tenant: TenantId, state: &str) -> Uuid {
    let vm = Uuid::new_v4();
    sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state) VALUES ($1, $2, 'hub', $3)")
        .bind(vm)
        .bind(tenant.0)
        .bind(state)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    vm
}

/// The hub's machine has booted and enrolled once.
async fn enrolled(tdb: &TestDb, tenant: TenantId, vm: Uuid) {
    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, expires_at) \
         VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
    )
    .bind(vm.simple().to_string())
    .bind(tenant.0)
    .bind(vm)
    .bind(format!("spiffe://backplane.enterprise/tenant/{tenant}/vm/{vm}"))
    .execute(tdb.admin_pool())
    .await
    .unwrap();
}

async fn set_restore(tdb: &TestDb, vm: Uuid) {
    sqlx::query(
        "INSERT INTO boat_vm_disks (tenant_id, vm_id, restore_image_id) SELECT tenant_id, id, $2 FROM boat_vms WHERE id = $1 \
         ON CONFLICT (tenant_id, vm_id) DO UPDATE SET restore_image_id = excluded.restore_image_id",
    )
        .bind(vm)
        .bind(RESTORE_IMAGE)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
}

async fn restore_image(tdb: &TestDb, vm: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT restore_image_id FROM boat_vm_disks WHERE vm_id = $1")
        .bind(vm)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_new_disk_is_tagged_for_the_schedule_only_when_backups_are_on() {
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let t = tdb.tenant("acme").await;
    for on in [true, false] {
        let fake = Arc::new(Fake::default());
        let vm = hub(&tdb, t, "stopped").await;
        fake.reply(NO_INSTANCES);
        fake.reply(LAUNCHED);
        provisioner(&tdb, &fake, on).start_vm(t, vm).await.unwrap();
        let calls = fake.calls();
        let run = calls.last().unwrap();
        assert_eq!(get(run, "ImageId"), Some(BASE_IMAGE));
        if on {
            let want = [
                ("backplane:managed", "true".to_string()),
                ("backplane:tenant_id", t.to_string()),
                ("backplane:vm_id", vm.to_string()),
                ("backplane:backup", "hub".to_string()),
                ("backplane:assignment_gen", "0".to_string()),
            ];
            assert_eq!(get(run, "TagSpecification.2.ResourceType"), Some("volume"));
            for (i, (k, v)) in want.iter().enumerate() {
                assert_eq!(get(run, &format!("TagSpecification.2.Tag.{}.Key", i + 1)), Some(*k));
                assert_eq!(get(run, &format!("TagSpecification.2.Tag.{}.Value", i + 1)), Some(v.as_str()));
            }
        } else {
            assert!(!run.iter().any(|(k, _)| k.starts_with("TagSpecification.2")));
        }
    }
}

#[tokio::test]
async fn a_hub_that_lost_its_machine_is_restored_and_never_started_empty() {
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let t = tdb.tenant("acme").await;
    let other = tdb.tenant("other").await;
    let vm = hub(&tdb, t, "stopped").await;
    enrolled(&tdb, t, vm).await;
    let fake = Arc::new(Fake::default());
    let prov = provisioner(&tdb, &fake, true);

    fake.reply(NO_INSTANCES);
    let err = prov.start_vm(t, vm).await.unwrap_err();
    assert!(matches!(&err, Error::Conflict(m) if m.contains("restored")), "got {err:?}");
    assert_eq!(actions(&fake.calls()), ["DescribeInstances"], "nothing was launched");

    // An image of another tenant's hub, of another hub, or one that is gone.
    set_restore(&tdb, vm).await;
    for items in [
        vec![(RESTORE_IMAGE, other.0, vm, false)],
        vec![(RESTORE_IMAGE, t.0, Uuid::new_v4(), false)],
        vec![],
    ] {
        fake.reply(NO_INSTANCES);
        fake.reply(tagged("imagesSet", "imageId", &items, ""));
        let err = prov.start_vm(t, vm).await.unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
        assert_eq!(actions(&fake.calls()), ["DescribeInstances", "DescribeImages"]);
    }

    // The hub was given to someone else since: not with the earlier person's home.
    let next = hub(&tdb, t, "stopped").await;
    let user = tdb.user(t, bp_ent_core::Role::OrgAdmin).await;
    set_restore(&tdb, next).await;
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1")
        .bind(next)
        .bind(user.user_id.0)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    fake.reply(NO_INSTANCES);
    fake.reply(tagged("imagesSet", "imageId", &[(RESTORE_IMAGE, t.0, next, false)], ""));
    let err = prov.start_vm(t, next).await.unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "got {err:?}");
    assert_eq!(actions(&fake.calls()), ["DescribeInstances", "DescribeImages"]);

    // A lost reply keeps the image, so the retry asks for the same launch.
    let ours = tagged("imagesSet", "imageId", &[(RESTORE_IMAGE, t.0, vm, false)], "");
    fake.reply(NO_INSTANCES);
    fake.reply(ours.clone());
    fake.fail(Error::upstream(anyhow::anyhow!("connection reset")));
    prov.start_vm(t, vm).await.unwrap_err();
    let first = fake.calls().pop().unwrap();
    assert_eq!(restore_image(&tdb, vm).await.as_deref(), Some(RESTORE_IMAGE));

    fake.reply(NO_INSTANCES);
    fake.reply(ours);
    fake.reply(LAUNCHED);
    prov.start_vm(t, vm).await.unwrap();
    let run = fake.calls().pop().unwrap();
    assert_eq!(get(&run, "ImageId"), Some(RESTORE_IMAGE));
    assert_eq!(get(&run, "ClientToken"), get(&first, "ClientToken"));
    assert_eq!(get(&run, "TagSpecification.1.Tag.4.Value"), Some(vm.to_string().as_str()), "the same hub");
    assert_eq!(restore_image(&tdb, vm).await, None, "used once");
    let user_data = |call: &Call| String::from_utf8(B64.decode(get(call, "UserData").unwrap()).unwrap()).unwrap();
    assert_eq!(get(&run, "UserData"), get(&first, "UserData"));
    assert!(user_data(&run).contains("\nbootcmd:\n  - [cloud-init-per, instance, bp-drop-old-cert, rm,"));

    // Stopped and started again, it keeps its certificate: nothing would enroll it anew.
    fake.reply(instances(&[(t.0, vm, "stopped")]));
    fake.reply("<ModifyInstanceAttributeResponse/>");
    fake.reply("<StartInstancesResponse/>");
    prov.start_vm(t, vm).await.unwrap();
    let calls = fake.calls();
    let resumed = String::from_utf8(B64.decode(get(&calls[1], "UserData.Value").unwrap()).unwrap()).unwrap();
    assert!(!resumed.contains("bootcmd") && !resumed.contains("${"), "{resumed}");
}

/// A launch that never enrolled has no certificate, and its disk counts all the same.
#[tokio::test]
async fn a_launched_hub_is_known_to_have_a_disk_before_it_enrolls() {
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let t = tdb.tenant("acme").await;
    let fake = Arc::new(Fake::default());
    let prov = provisioner(&tdb, &fake, true);
    // Seen from the reply of the launch, or, when that was lost, from the machine itself.
    for reply_lost in [false, true] {
        let vm = hub(&tdb, t, "stopped").await;
        fake.reply(NO_INSTANCES);
        if reply_lost {
            fake.fail(Error::upstream(anyhow::anyhow!("connection reset")));
            prov.start_vm(t, vm).await.unwrap_err();
            fake.reply(instances(&[(t.0, vm, "running")]));
        } else {
            fake.reply(LAUNCHED);
        }
        prov.start_vm(t, vm).await.unwrap();
        fake.reply(NO_INSTANCES);
        fake.reply(instances(&[(t.0, vm, "terminated")]));
        let err = prov.start_vm(t, vm).await.unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m.contains("restored")), "reply_lost={reply_lost}: {err:?}");
        fake.replies.lock().unwrap().clear();
        assert!(!actions(&fake.calls()).iter().skip(4).any(|a| *a == "RunInstances"));
    }
}

/// Wake holds the hub's row locked while the provisioner launches it.
#[tokio::test]
async fn the_wake_route_restores_a_hub_without_blocking_itself() {
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let t = tdb.tenant("acme").await;
    let admin = tdb.user(t, bp_ent_core::Role::OrgAdmin).await;
    let token = tdb.token(&admin, bp_ent_core::AuthKind::UserToken).await;
    let vm = hub(&tdb, t, "stopped").await;
    enrolled(&tdb, t, vm).await;
    set_restore(&tdb, vm).await;
    let fake = Arc::new(Fake::default());
    fake.reply(NO_INSTANCES);
    fake.reply(tagged("imagesSet", "imageId", &[(RESTORE_IMAGE, t.0, vm, false)], ""));
    fake.reply(LAUNCHED);
    let mut state = RelayState::with_ca(tdb.app_ctx(), Arc::new(BoatCa::generate_ephemeral("Test CA").unwrap()));
    state.provisioner = Arc::new(provisioner(&tdb, &fake, true));
    let wake = Request::builder()
        .method("POST")
        .uri(format!("/v1/vms/{vm}/wake"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(20), router_with_state(state).oneshot(wake))
        .await
        .expect("wake blocked on its own row lock")
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(get(fake.calls().last().unwrap(), "ImageId"), Some(RESTORE_IMAGE));
    assert_eq!(restore_image(&tdb, vm).await, None);
}

#[tokio::test]
async fn only_a_deleted_hub_or_a_closed_workspace_retires_backups() {
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let t = tdb.tenant("acme").await;
    let closed = tdb.tenant("closed").await;
    let kept = hub(&tdb, t, "stopped").await;
    let deleted = hub(&tdb, t, "terminated").await;
    let left = hub(&tdb, closed, "stopped").await;
    // Closed before its first snapshot.
    let early = hub(&tdb, closed, "stopped").await;
    let unknown = Uuid::new_v4();
    sqlx::query("UPDATE tenants SET status = 'deleted', deleted_at = now() WHERE id = $1")
        .bind(closed.0)
        .execute(tdb.admin_pool())
        .await
        .unwrap();

    let fake = Arc::new(Fake::default());
    let machines = Arc::new(LocalMockProvisioner::tracking());
    machines.start_vm(closed, left).await.unwrap();
    for (owner, vm) in [(closed, early), (t, kept), (closed, unknown)] {
        machines.start_vm(owner, vm).await.unwrap();
    }
    let sweep = RetireSweep::new(tdb.app_ctx().db.clone(), machines.clone(), fake.clone());
    fake.reply(instances(&[
        (closed.0, left, "stopped"),
        (closed.0, early, "stopped"),
        (closed.0, unknown, "stopped"),
        (t.0, kept, "stopped"),
    ]));
    fake.reply(tagged(
        "snapshotSet",
        "snapshotId",
        &[("snap-kept", t.0, kept, false), ("snap-del1", t.0, deleted, false), ("snap-old", t.0, deleted, true)],
        "page2",
    ));
    fake.reply(tagged(
        "snapshotSet",
        "snapshotId",
        &[("snap-del2", t.0, deleted, false), ("snap-lost", t.0, unknown, false), ("snap-left", closed.0, left, false)],
        "",
    ));
    fake.reply("<CreateTagsResponse/>");
    fake.reply("<CreateTagsResponse/>");
    assert_eq!(sweep.run_once().await.unwrap(), 3);

    let calls = fake.calls();
    assert_eq!(get(&calls[2], "NextToken"), Some("page2"));
    let mut marked: Vec<String> = Vec::new();
    for c in &calls[3..] {
        assert_eq!(get(c, "Action"), Some("CreateTags"));
        assert_eq!(get(c, "Tag.1.Key"), Some("backplane:retired"));
        assert_eq!(get(c, "Tag.2.Key"), None, "the only tag the server's role may set");
        marked.extend(c.iter().filter(|(k, _)| k.starts_with("ResourceId.")).map(|(_, v)| v.clone()));
    }
    marked.sort();
    assert_eq!(marked, ["snap-del1", "snap-del2", "snap-left"]);
    let mut live = machines.list_running_all().await.unwrap().unwrap();
    live.sort_by_key(|(_, vm)| *vm != kept);
    assert_eq!(live, [(t, kept), (closed, unknown)], "closed: with or without a backup; never one without a row");
}
