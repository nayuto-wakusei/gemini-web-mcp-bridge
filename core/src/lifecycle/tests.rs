use super::*;

fn queue_entry(tx: &mut Tx<'_>, cursor: u64, status: &str, fields: Value) -> Result<()> {
    let id = format!("task_{cursor}");
    let mut task = json!({
        "id": id, "cursor":cursor, "status":status,
        "slot_id":"reader", "queue":"inbox", "available_at": 0
    });
    for (key, value) in fields.as_object().unwrap() {
        task[key] = value.clone();
    }
    tx.put(&format!("queue:reader:{cursor:020}"), &json!(id))?;
    tx.put(&format!("task:{id}"), &task)
}

fn queued(tx: &Tx<'_>, args: Value) -> Result<Value> {
    let account = json!({"principal_id":"reader","queue":"inbox"});
    let mut request = json!({"queue":"inbox","status":"queued"});
    for (key, value) in args.as_object().unwrap() {
        request[key] = value.clone();
    }
    list(tx, &account, &request)
}

#[test]
fn queue_scan_reaches_pending_tasks_after_terminal_history() -> Result<()> {
    let (_directory, app) = crate::test_app()?;
    let statuses = ["completed", "failed", "expired", "cancelled"];
    app.write(|tx| {
        for cursor in 1..=320 {
            queue_entry(
                tx,
                cursor,
                statuses[cursor as usize % statuses.len()],
                json!({}),
            )?;
        }
        queue_entry(tx, 321, "queued", json!({}))?;
        queue_entry(tx, 322, "queued", json!({}))
    })?;
    app.read(|tx| {
        let all = queued(tx, json!({}))?;
        assert_eq!(all["tasks"].as_array().unwrap().len(), 2);
        assert_eq!(all["tasks"][0]["id"], "task_321");
        assert_eq!(all["tasks"][1]["id"], "task_322");
        assert_eq!(all["next_cursor"], Value::Null);
        let first = queued(tx, json!({"limit":1}))?;
        assert_eq!(first["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(first["next_cursor"], 321);
        let last = queued(tx, json!({"after":first["next_cursor"],"limit":1}))?;
        assert_eq!(last["tasks"], json!([all["tasks"][1]]));
        assert_eq!(last["next_cursor"], Value::Null);
        assert!(queued(tx, json!({"queue":"other"})).is_err());
        Ok(())
    })
}

#[test]
fn queue_scan_obeys_filters_and_exact_page_boundaries() -> Result<()> {
    let (_directory, app) = crate::test_app()?;
    app.write(|tx| {
        for cursor in 1..=512 {
            let fields = match cursor {
                512 => json!({}),
                _ if cursor % 3 == 0 => json!({"slot_id":"other"}),
                _ if cursor % 3 == 1 => json!({"queue":"other"}),
                _ => json!({"available_at":u64::MAX}),
            };
            queue_entry(tx, cursor, "queued", fields)?;
        }
        tx.put("queue:reader2:00000000000000000513", &json!("absent"))
    })?;
    app.read(|tx| {
        let tail = queued(tx, json!({"limit":1}))?;
        assert_eq!(tail["tasks"][0]["cursor"], 512);
        assert_eq!(tail["next_cursor"], Value::Null);
        for args in [
            json!({"after":512}),
            json!({"after":u64::MAX}),
            json!({"status":"failed"}),
        ] {
            assert_eq!(queued(tx, args)?, json!({"tasks":[],"next_cursor":null}));
        }
        Ok(())
    })
}

#[test]
fn queue_scan_does_not_consume_the_first_task_over_budget() -> Result<()> {
    let (_directory, app) = crate::test_app()?;
    app.write(|tx| {
        for cursor in 1..=5 {
            queue_entry(tx, cursor, "queued", json!({"prompt":"文".repeat(14_000)}))?;
        }
        Ok(())
    })?;
    app.read(|tx| {
        let first = queued(tx, json!({}))?;
        assert!(serde_json::to_vec(&first)?.len() <= 384 * 1024);
        assert_eq!(first["tasks"].as_array().unwrap().len(), 4);
        assert_eq!(first["next_cursor"], 4);
        let last = queued(tx, json!({"after":first["next_cursor"]}))?;
        assert_eq!(last["tasks"][0]["cursor"], 5);
        assert_eq!(last["next_cursor"], Value::Null);
        Ok(())
    })
}

fn indexed_task(id: &str, phase: &str) -> Value {
    json!({
        "id": id, "internal_phase": phase, "slot_id": "reader", "queue": "inbox",
        "provider": "dot", "available_at": 0, "revision": 1,
    })
}

#[test]
fn sparse_active_list_keeps_cursor_order_and_does_not_open_history() -> Result<()> {
    let (_directory, app) = crate::test_app()?;
    app.write(|tx| {
        for seq in 1..=320 {
            tx.save_task(&indexed_task(&format!("history_{seq}"), "completed"))?;
        }
        tx.put("queue:reader:00000000000000000037", &json!("absent"))?;
        tx.put("active:history_12", &Value::Null)?;
        tx.put("active:missing", &Value::Null)?;
        tx.save_task(&indexed_task("z_first", "lease_reserved"))?;
        tx.save_task(&indexed_task("a_second", "queued"))
    })?;
    app.read(|tx| {
        let first = queued(tx, json!({"limit":1}))?;
        assert_eq!(first["tasks"][0]["id"], "z_first");
        assert_eq!(first["next_cursor"], 321);
        let second = queued(tx, json!({"limit":1, "after":321}))?;
        assert_eq!(second["tasks"][0]["id"], "a_second");
        assert_eq!(second["next_cursor"], Value::Null);
        Ok(())
    })?;
    app.write(|tx| {
        tx.save_task(&indexed_task("running", "claimed_by_model"))?;
        let mut later = indexed_task("deferred", "queued");
        later["available_at"] = json!(u64::MAX);
        tx.save_task(&later)
    })?;
    app.read(|tx| {
        let running = queued(tx, json!({"status":"running"}))?;
        assert_eq!(running["tasks"][0]["id"], "running");
        for args in [
            json!({"after": 322}),
            json!({"status": "running", "after": 323}),
        ] {
            assert_eq!(queued(tx, args)?, json!({"tasks": [], "next_cursor":null}));
        }
        Ok(())
    })?;
    app.write(|tx| {
        for id in ["z_first", "a_second", "running", "deferred"] {
            let mut task = tx.require(&format!("task:{id}"))?;
            task["internal_phase"] = json!("completed");
            tx.save_task(&task)?;
        }
        tx.del("active:history_12")?;
        tx.del("active:missing")
    })?;
    app.read(|tx| {
        assert_eq!(
            queued(tx, json!({}))?,
            json!({"tasks": [], "next_cursor":null})
        );
        Ok(())
    })
}

#[test]
fn active_list_keeps_oversize_first_item_and_next_cursor() -> Result<()> {
    let (_directory, app) = crate::test_app()?;
    app.write(|tx| {
        let mut first = indexed_task("z_large", "queued");
        first["prompt"] = json!("文".repeat(70_000));
        tx.save_task(&first)
    })?;
    app.read(|tx| {
        let one = queued(tx, json!({}))?;
        assert!(serde_json::to_vec(&one)?.len() > 384 * 1024);
        assert_eq!(one["tasks"][0]["id"], "z_large");
        assert_eq!(one["next_cursor"], Value::Null);
        Ok(())
    })?;
    app.write(|tx| tx.save_task(&indexed_task("a_next", "queued")))?;
    app.read(|tx| {
        let page = queued(tx, json!({}))?;
        assert_eq!(page["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(page["next_cursor"], 1);
        let next = queued(tx, json!({"after": page["next_cursor"]}))?;
        assert_eq!(next["tasks"][0]["id"], "a_next");
        assert_eq!(next["next_cursor"], Value::Null);
        Ok(())
    })
}

#[test]
fn active_list_falls_back_for_incomplete_legacy_indices() -> Result<()> {
    let (_directory, app) = crate::test_app()?;
    app.write(|tx| {
        tx.save_task(&indexed_task("modern", "queued"))?;
        queue_entry(tx, 2, "queued", json!({}))
    })?;
    app.read(|tx| {
        let result = queued(tx, json!({}))?;
        assert_eq!(result["tasks"][0]["id"], "modern");
        assert_eq!(result["tasks"][1]["id"], "task_2");
        Ok(())
    })?;
    app.write(|tx| {
        tx.put("system:cursor", &json!(2))?;
        tx.put("system:active_index_verified_v1", &json!(false))
    })?;
    app.read(|tx| {
        let result = queued(tx, json!({"after":1}))?;
        assert_eq!(result["tasks"][0]["id"], "task_2");
        Ok(())
    })
}

fn stalled_task(id: &str, at: u64) -> Value {
    json!({
        "id": id, "slot_id": "source", "queue": "source-work", "provider": "dot",
        "model": "astra", "internal_phase": "queued", "lease_generation": 0,
        "message_seq": 0, "subagent_count": 1, "revision": 1, "created_at": at,
    })
}

fn stalled_slot_accounts(tx: &mut Tx<'_>) -> Result<()> {
    for slot in ["source", "destination"] {
        tx.put(
            &format!("acct:{slot}"),
            &json!({
                "principal_id": slot, "provider": "dot", "queue": format!("{slot}-work"),
                "enabled": true, "scopes": ["work"], "hard_cap": 3, "soft_cap": 3,
                "cooldown_until": 0,
            }),
        )?;
    }
    Ok(())
}



#[test]
fn automatic_cooldowns_do_not_replace_a_longer_existing_reason() -> Result<()> {
    let (_directory, app) = crate::test_app()?;
    let tick = now();
    app.write(|tx| {
        stalled_slot_accounts(tx)?;
        let mut account = tx.require("acct:source")?;
        account["cooldown_until"] = json!(tick + 1_800_000);
        account["cooldown_reason"] = json!("longer-window");
        tx.put("acct:source", &account)?;
        for id in ["queued_first", "queued_second"] {
            queued::record_unclaimed(tx, &stalled_task(id, tick - 40_000), tick)?;
        }
        for id in ["claimed_first", "claimed_second"] {
            let mut task = stalled_task(id, tick - 40_000);
            task["internal_phase"] = json!("claimed_by_model");
            task["claimed_at"] = json!(tick - 30_000);
            task["lease_expires_at"] = json!(tick);
            queued::stamp_stalled_claim(tx, &mut task)?;
            queued::record_stalled(tx, &task, tick)?;
        }
        let account = tx.require("acct:source")?;
        assert_eq!(account["cooldown_until"], tick + 1_800_000);
        assert_eq!(account["cooldown_reason"], "longer-window");
        Ok(())
    })
}

#[test]
fn notification_preflight_agrees_with_delay_and_dot_reminder_boundaries() {
    let start = now();
    let mut task = stalled_task("waiting", start);
    task["defer_notify"] = json!(true);
    task["available_at"] = json!(start + 1_000);
    assert!(!queued::notification_due(&task, start + 999));
    assert!(queued::notification_due(&task, start + 1_000));
    // V2.2.20: once defer_notify is cleared, no 90s/240s blind claim reminders are emitted
    task["defer_notify"] = json!(false);
    assert!(!queued::notification_due(&task, start + 90_999));
    assert!(!queued::notification_due(&task, start + 91_000));
    assert!(!queued::notification_due(&task, start + 241_000));
}

#[test]
fn old_tasks_and_explicit_lease_lengths_keep_their_priorities() {
    let mut task = json!({"provider":"gemini_web","mode":"task"});
    assert_eq!(lease_deadline(50, &task, &json!({})), 1_800_050);
    task["mode"] = json!("chat");
    assert_eq!(lease_deadline(50, &task, &json!({})), 900_050);
    task["provider"] = json!("dot");
    assert_eq!(lease_deadline(50, &task, &json!({})), 900_050);
    task["lease_ttl_sec"] = json!(3600);
    assert_eq!(
        lease_deadline(50, &task, &json!({"lease_seconds":null})),
        3_600_050
    );
    assert_eq!(
        lease_deadline(50, &task, &json!({"lease_seconds":60})),
        60_050
    );
    task["lease_ttl_sec"] = json!(7200);
    assert_eq!(lease_deadline(50, &task, &json!({})), 7_200_050);
    assert_eq!(
        lease_deadline(50, &task, &json!({"lease_seconds":7201})),
        7_200_050
    );
}

