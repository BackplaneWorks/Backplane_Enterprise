// `sqlx::migrate!` embeds ./migrations at compile time, but cargo does not
// know the folder is an input: without this, adding a migration file leaves
// a stale binary that silently runs without it.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
