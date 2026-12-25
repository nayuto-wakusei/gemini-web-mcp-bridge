use super::*;

#[tokio::test]
async fn spawn_time_limits_inherit_and_validate_the_whole_batch() -> Result<()> {
    let (_dir, app) = test_app()?;
    dot(&app, "time-limits", 3, 3).await?;
    for (key, invalid) in [
        ("lease_ttl_sec", json!(299)),
        ("lease_ttl_sec", json!(7201)),
        ("soft_deadline_minutes", json!(4)),
        ("soft_deadline_minutes", json!(121)),
        ("soft_deadline_minutes", json!(15.2)),
        ("lease_ttl_sec", json!("1200")),
    ] {
        let mut bad = spawn_request();
        bad[key] = invalid;
        code(call(&app, "swarm_spawn", &bad).await, "INVALID_ARGUMENT");
        let batch = json!({"workers":[spawn_request(),bad]});
        code(call(&app, "swarm_spawn", &batch).await, "INVALID_ARGUMENT");
    }
    assert!(app.read(|tx| tx.active_tasks())?.is_empty());
    let mut request = spawn_request();
    request["lease_ttl_sec"] = json!(300);
    request["soft_deadline_minutes"] = json!(120);
    request["workers"] = json!([{},{"lease_ttl_sec":7200,"soft_deadline_minutes":5}]);
    let result = call(&app, "swarm_spawn", &request).await?;
    for (index, ttl, minutes) in [(0, 300, 120), (1, 7200, 5)] {
        let id = task_id(&result["tasks"][index])?;
        let task = stored(&app, id)?;
        assert_eq!(task["lease_ttl_sec"], ttl);
        assert_eq!(task["soft_deadline_minutes"], minutes);
    }
    Ok(())
}

