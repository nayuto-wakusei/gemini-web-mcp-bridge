use crate::{App, Tx, active, ident, now, phase, runner, sha, text, token, uid, workspace};
use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

mod io;
pub(crate) use io::{ReadChanges, ReadLedger};
pub(crate) fn has_ws_io_activity(task: &Value) -> bool {
    io::last_activity_at(task).is_some()
}
#[cfg(test)]
mod io_tests;
mod queued;
mod recovery;
mod runtime;
#[cfg(test)]
mod tests;
pub(crate) mod web_recovery;
pub(crate) const MAX_LEASE_SECONDS: u64 = 7200;
const PLATFORM_TRANSIENT_COOLDOWN_MS: u64 = 240_000;
pub(crate) use queued::claim_start_at;
pub(crate) use queued::has_no_claim_activity;
pub(crate) use queued::record_cooldown as record_rate_limit;
pub(crate) use queued::record_stalled_first_report;
pub(crate) use queued::reset_stalled;
pub(crate) use queued::reset_stalled_on_activity;
pub(crate) use queued::reset_unclaimed;
pub(crate) use queued::stalled_activity_after;
pub(crate) use recovery::{
    GEMINI_MAX_SUBAGENTS, GeminiParallelism, StopReason, claim_deadline, compare_runtime,
};
use runtime::record_runtime;
pub(crate) use runtime::{record_observed, verified_value, visible_verification};

fn external(task: &Value) -> Value {
    let mut result = json!({});
    for key in [
        "id",
        "task_id",
        "queue",
        "name",
        "status",
        "internal_phase",
        "revision",
        "cursor",
        "instructions",
        "payload",
        "model",
        "mode",
        "effort",
        "subagent_count",
        "gemini_parallelism",
        "created_at",
        "claimed_at",
        "lease_ttl_sec",
        "soft_deadline_minutes",
        "completed_at",
        "requested_runtime",
        "verified_runtime",
        "progress",
        "result",
        "result_id",
        "error",
    ] {
        if let Some(value) = task.get(key)
            && (key != "gemini_parallelism" || !value.is_null())
        {
            result[key] = value.clone();
        }
    }
    if result["instructions"].is_null() {
        result["instructions"] = task["prompt"].clone();
    }
    let prompt = task["prompt"].clone();
    result["payload"] = json!({"prompt":prompt,"requested_runtime":task["requested_runtime"]});
    result
}

fn permitted_account(tx: &Tx<'_>, principal: &Value) -> Result<Value> {
    let slot = text(principal, "principal_id")?;
    ensure!(ident(slot), "UNAUTHORIZED");
    let account = tx.require(&format!("acct:{slot}"))?;
    ensure!(account["enabled"] == true, "ACCOUNT_DISABLED");
    Ok(account)
}

#[cfg(test)]
fn list(tx: &Tx<'_>, account: &Value, args: &Value) -> Result<Value> {
    list_at(tx, account, args, now())
}

fn list_at(
    tx: &Tx<'_>,
    account: &Value,
    args: &Value,
    at: u64,
) -> Result<Value> {
    const BATCH: usize = 256;
    const BUDGET: usize = 384 * 1024;

    let slot = text(account, "principal_id")?;
    let prefix = format!("queue:{slot}:");
    ensure!(args["queue"] == account["queue"], "FORBIDDEN");
    let after = args["after"].as_u64().unwrap_or_default();
    let limit = args["limit"].as_u64().unwrap_or(25) as usize;
    let mut position = format!("{prefix}{after:020}");
    let mut found = Vec::<Value>::new();
    let mut reply = json!({"tasks":[],"next_cursor":u64::MAX});
    let mut bytes = serde_json::to_vec(&reply)?.len();
    let visible = |task: &Value| {
        task["slot_id"] == account["principal_id"]
            && task["queue"] == account["queue"]
            && args
                .get("status")
                .is_none_or(|status| status == &task["status"])
            && task["available_at"].as_u64().unwrap_or(0) <= at
    };
    let mut append = |task: &Value| -> Result<Option<Value>> {
        let view = external(task);
        bytes += serde_json::to_vec(&view)?.len() + usize::from(!found.is_empty());
        if let Some(previous) = found.last()
            && (found.len() >= limit || bytes > BUDGET)
        {
            return Ok(Some(previous["cursor"].clone()));
        }
        found.push(view);
        Ok(None)
    };
    if matches!(args["status"].as_str(), Some("queued" | "running")) {
        let verified = tx
            .get("system:active_index_verified_v1")?
            .and_then(|value| value.as_bool());
        let indexed = match verified {
            Some(verified) => verified,
            None => match tx.get("system:cursor")?.and_then(|value| value.as_u64()) {
                Some(last) => tx
                    .page(&prefix, &format!("{prefix}{last:020}"), 1)?
                    .is_empty(),
                None => tx.page(&prefix, &position, 1)?.is_empty(),
            },
        };
        if indexed {
            let capacity = limit.max(1).saturating_add(1);
            let mut pending = std::collections::BTreeMap::new();
            let mut anchor = "active:".to_owned();
            loop {
                let rows = tx.page("active:", &anchor, BATCH)?;
                let exhausted = rows.len() < BATCH;
                for (key, _) in rows {
                    let id = &key["active:".len()..];
                    if let Some(task) = tx.get(&format!("task:{id}"))?
                        && active(&task)
                        && visible(&task)
                        && let Some(cursor) =
                            task["cursor"].as_u64().filter(|cursor| *cursor > after)
                        && (pending.len() < capacity
                            || pending
                                .last_key_value()
                                .is_some_and(|(last, _)| cursor < *last))
                        && tx
                            .get(&format!("{prefix}{cursor:020}"))?
                            .as_ref()
                            .and_then(Value::as_str)
                            == Some(id)
                    {
                        pending.insert(cursor, task);
                        if pending.len() > capacity {
                            pending.pop_last();
                        }
                    }
                    anchor = key;
                }
                if exhausted {
                    break;
                }
            }
            let mut next_cursor = Value::Null;
            for task in pending.into_values() {
                if let Some(cursor) = append(&task)? {
                    next_cursor = cursor;
                    break;
                }
            }
            reply["tasks"] = Value::Array(found);
            reply["next_cursor"] = next_cursor;
            return Ok(reply);
        }
    }
    let cursor = 'scan: loop {
        let keys = tx.page(&prefix, &position, BATCH)?;
        let exhausted = keys.len() < BATCH;
        for (key, id) in keys {
            ensure!(key > position, "CORRUPT_TASK_CURSOR");
            position = key;
            let Some(id) = id.as_str() else {
                bail!("INVALID_TASK_ID")
            };
            let task = tx.require(&format!("task:{id}"))?;
            if visible(&task)
                && let Some(cursor) = append(&task)?
            {
                break 'scan cursor;
            }
        }
        if exhausted {
            break Value::Null;
        }
    };
    reply["tasks"] = Value::Array(found);
    reply["next_cursor"] = cursor;
    Ok(reply)
}

fn lease_valid(task: &Value, args: &Value) -> Result<()> {
    let digest = sha(text(args, "lease_token")?);
    let expected = task["lease_hash"].as_str().unwrap_or("");
    ensure!(
        bool::from(expected.as_bytes().ct_eq(digest.as_bytes())),
        "LEASE_INVALID"
    );
    Ok(())
}

pub(crate) fn last_activity_at(task: &Value) -> Option<u64> {
    let approval = task["last_approval_activity_at"].as_u64().filter(|_| {
        task["provider"] == "gemini_web"
            && task["mode"] == "task"
            && task["lease_generation"].as_u64().is_some_and(|generation| {
                generation != 0 && task["approval_activity_generation"] == generation
            })
    });
    [
        task["last_heartbeat_at"].as_u64(),
        task["progress"]["at"].as_u64(),
        task["claimed_at"].as_u64(),
        task["lease_recovered_at"].as_u64(),
        io::last_activity_at(task),
        approval,
    ]
    .into_iter()
    .flatten()
    .max()
    .or_else(|| task["created_at"].as_u64())
}

pub(crate) fn idle_sec(task: &Value, at: u64) -> Option<u64> {
    last_activity_at(task).map(|last| at.saturating_sub(last) / 1000)
}

pub(crate) fn lease_elapsed(task: &Value, at: u64) -> bool {
    phase(task) == "claimed_by_model"
        && task["lease_expires_at"]
            .as_u64()
            .is_some_and(|deadline| at >= deadline)
}

fn lease_deadline(start: u64, task: &Value, args: &Value) -> u64 {
    let default = if task["provider"] == "gemini_web" && task["mode"] == "task" {
        1800
    } else {
        900
    };
    start.saturating_add(
        args["lease_seconds"]
            .as_u64()
            .or_else(|| task["lease_ttl_sec"].as_u64())
            .unwrap_or(default)
            .clamp(30, MAX_LEASE_SECONDS)
            .saturating_mul(1000),
    )
}

fn grant(app: &App, task: &mut Value, args: &Value, epoch: u64) -> Result<Value> {
    let recovering = task["provider"] == "gemini_web" && phase(task) == "claimed_by_model";
    let web_rotation = recovering;
    ensure!(
        task["available_at"].as_u64().unwrap_or(0) <= epoch,
        "NOT_READY"
    );
    let prior_io = recovering && io::last_activity_at(task).is_some();
    if web_rotation {
        app.recovery.consume(task, args, epoch)?;
    } else if task["provider"] == "gemini_web" {
        ensure!(phase(task) == "send_permitted_unclaimed", "NOT_PERMITTED");
        ensure!(
            bool::from(
                text(task, "claim_token_hint")?
                    .as_bytes()
                    .ct_eq(text(args, "claim_token_hint")?.as_bytes())
            ),
            "LEASE_INVALID"
        );
    } else {
        if recovering {
            ensure!(
                task["lease_expires_at"]
                    .as_u64()
                    .is_some_and(|end| epoch < end),
                "LEASE_EXPIRED"
            );
            ensure!(
                task["claimed_at"].is_u64()
                    && task["lease_generation"]
                        .as_u64()
                        .is_some_and(|generation| generation > 0),
                "LEASE_INVALID"
            );
        } else {
            ensure!(phase(task) == "queued", "ALREADY_CLAIMED");
            ensure!(
                claim_deadline(app, task).is_none_or(|deadline| epoch < deadline),
                "LEASE_EXPIRED"
            );
        }
        let next = task["lease_generation"]
            .as_u64()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("LEASE_INVALID"))?;
        task["lease_generation"] = json!(next);
    }
    let lease = token();
    task["lease_hash"] = json!(sha(&lease));
    if recovering {
        if prior_io {
            task["dot_had_io_activity"] = json!(true);
        }
        task["lease_recovered_at"] = json!(epoch);
    } else {
        task["claimed_at"] = json!(epoch);
        task["lease_recovered_at"] = Value::Null;
        if let Some(fields) = task.as_object_mut() {
            fields.remove("dot_first_report_rerouted_gen");
            fields.remove("dot_first_report_rerouted_at");
            fields.remove("dot_had_io_activity");
        }
    }
    task["internal_phase"] = json!("claimed_by_model");
    task["status"] = json!("running");
    if !web_rotation {
        let mut deadline = lease_deadline(epoch, task, args);
        if recovering && args["lease_seconds"].is_null() {
            deadline = deadline.max(task["lease_expires_at"].as_u64().unwrap_or_default());
        }
        task["lease_expires_at"] = json!(deadline);
        io::grant(task, epoch, deadline);
        task["reminders"] = json!(0);
    }
    let mut policy = json!({
        "access":task["workspace"]["access"].as_str().unwrap_or("none"),
        "applies_to":"workspace",
        "inbox":{"access":"ro"},
        "outbox":{"writable":true,"target_root":"outbox","write_once":true},
        "description":"access 只表示额外挂载目录 workspace 的权限。任务附件 inbox 只读。持有效租约可向交卷箱 outbox 提交新文件，即使 access 为 none 或 ro。rel_path 填相对文件名，不加 outbox/ 前缀。"
    });
    if task["workspace"].is_object() {
        for key in ["allowed_globs", "read_globs", "write_globs"] {
            if key == "allowed_globs" || task["workspace"].get(key).is_some() {
                policy[key] = task["workspace"][key].clone();
            }
        }
    }
    let response_policy = policy;
    let mut response = json!({"task":external(task),"lease_token":lease,"lease_generation":task["lease_generation"],
        "lease_expires_at":task["lease_expires_at"],
        "workspace_policy":response_policy,"inbox_manifest":task["inbox_manifest"]});
    if recovering {
        response["recovered"] = json!(true);
        response["artifact_count"] = json!(task["manifest"].as_array().map_or(0, Vec::len));
        response["recovery_note"] = json!(
            "已换发本任务凭证，旧凭证失效。用 workspace_list 查看已提交文件，未完成的分块请用新 file_id 从头上传；先用 heartbeat_task 核对补充消息，按 op_id 去重，处理后用 ack_steer_seq 确认连续序号。"
        );
    }
    Ok(response)
}

fn pending(task: &mut Value, args: &Value, heartbeat: bool) -> Result<Vec<Value>> {
    let dot = task["provider"] == "dot";
    if !dot {
        runner::prefer_heartbeat(task)?;
    }
    let same_lease = task["steer_lease_generation"] == task["lease_generation"];
    let acknowledged = task["acknowledged_steer_seq"].as_u64().unwrap_or_default();
    let delivered = if same_lease {
        task["delivered_steer_seq"].as_u64().unwrap_or(acknowledged)
    } else {
        acknowledged
    };
    let ack = args["ack_steer_seq"].as_u64().unwrap_or(acknowledged);
    ensure!(
        (acknowledged..=delivered).contains(&ack),
        "INVALID_ARGUMENT ack_steer_seq"
    );
    let after = args["steers_after"].as_u64().unwrap_or(delivered);
    ensure!(
        (ack..=delivered).contains(&after),
        "INVALID_ARGUMENT steers_after"
    );
    let through = task["recovery_steers_through"].as_u64();
    let replay = heartbeat && !dot && through.is_some_and(|limit| limit == 0 || ack < limit);
    let after = if replay { ack } else { after };
    task["acknowledged_steer_seq"] = json!(ack);
    task["steer_lease_generation"] = task["lease_generation"].clone();
    let mut messages: Vec<_> = task["steers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|steer| dot || steer["delivery_route"] == "pending_steers")
        .filter_map(|steer| {
            let sequence = steer.get("heartbeat_seq").unwrap_or(&steer["message_seq"]);
            if sequence.as_u64()? <= after {
                return None;
            }
            let mut message = json!({
                "message_seq":sequence,"op_id":steer["op_id"],"prompt":steer["prompt"],
                "attachments":steer["fallback_attachments"]
            });
            if sequence != &steer["message_seq"] {
                message["original_message_seq"] = steer["message_seq"].clone();
            }
            Some(message)
        })
        .collect();
    messages.sort_by_key(|message| message["message_seq"].as_u64());
    if let Some(last) = messages.last() {
        task["delivered_steer_seq"] =
            json!(delivered.max(last["message_seq"].as_u64().unwrap_or_default()));
    }
    if replay {
        let mut operations = std::collections::HashSet::new();
        for steer in task["steers"].as_array().into_iter().flatten() {
            let Some(sequence) = steer["message_seq"].as_u64() else {
                continue;
            };
            let gate = &task["runner_gates"][sequence.to_string().as_str()];
            let acknowledged = steer["delivery_route"] == "pending_steers"
                && steer["heartbeat_seq"].as_u64().unwrap_or(sequence) <= ack;
            let on_page = gate["send_permitted_at"].is_u64() && gate["op_id"] == steer["op_id"];
            if (acknowledged || on_page)
                && let Some(id) = steer["op_id"].as_str()
            {
                operations.insert(id.to_owned());
            }
        }
        messages.retain(|message| {
            message["op_id"]
                .as_str()
                .is_none_or(|id| operations.insert(id.to_owned()))
        });
        if through == Some(0) || messages.is_empty() {
            task["recovery_steers_through"] = messages
                .last()
                .map(|message| message["message_seq"].clone())
                .unwrap_or(Value::Null);
        }
    } else if through.is_some_and(|limit| limit > 0 && ack >= limit) {
        task["recovery_steers_through"] = Value::Null;
    }
    Ok(messages)
}

fn check_lease(task: &Value, args: &Value, at: u64) -> Result<()> {
    lease_valid(task, args)?;
    ensure!(
        phase(task) == "claimed_by_model"
            && task["lease_expires_at"].as_u64().unwrap_or_default() > at,
        "LEASE_EXPIRED"
    );
    Ok(())
}

fn account_io(task: &mut Value, input_size: u64, answer: &Value) -> Result<()> {
    let output_size = serde_json::to_vec(answer)?.len() as u64;
    task["gateway_visible_bytes_in"] = json!(
        task["gateway_visible_bytes_in"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(input_size)
    );
    task["gateway_visible_bytes_out"] = json!(
        task["gateway_visible_bytes_out"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(output_size)
    );
    let nonempty_frames = u64::from(input_size > 0) + u64::from(output_size > 0);
    task["gateway_visible_tokens_floor"] = json!(
        task["gateway_visible_tokens_floor"]
            .as_u64()
            .unwrap_or_default()
            .saturating_add(nonempty_frames)
    );
    Ok(())
}

fn complete_view(task: &Value) -> Value {
    json!({"task":external(task),"manifest":task["manifest"],"result_id":task["result_id"]})
}

fn finish_digest(args: &Value) -> Result<String> {
    let mut body = args.clone();
    if let Some(fields) = body.as_object_mut() {
        fields.remove("lease_token");
    }
    Ok(sha(serde_json::to_vec(&body)?))
}

pub fn call(
    app: &App,
    principal: &Value,
    name: &str,
    args: &Value,
    input_size: u64,
) -> Result<Value> {
    call_at(app, principal, name, args, input_size, now)
}

#[cfg(test)]
fn call_with_clock(
    app: &App,
    principal: &Value,
    name: &str,
    args: &Value,
    input_size: u64,
    clock: impl Fn() -> u64,
) -> Result<Value> {
    call_at(app, principal, name, args, input_size, clock)
}

pub(crate) fn call_http(
    app: &App,
    principal: &Value,
    name: &str,
    args: &Value,
    input_size: u64,
) -> Result<Value> {
    call_at(app, principal, name, args, input_size, now)
}

fn call_at(
    app: &App,
    principal: &Value,
    name: &str,
    args: &Value,
    input_size: u64,
    clock: impl Fn() -> u64,
) -> Result<Value> {
    if name == "list_tasks" {
        return app.read(|tx| list_at(tx, &permitted_account(tx, principal)?, args, clock()));
    }
    let id = text(args, "task_id")?;
    ensure!(ident(id), "TASK_NOT_FOUND");
    let load = |tx: &Tx<'_>| -> Result<Value> {
        let account = permitted_account(tx, principal)?;
        let task = tx.require(&format!("task:{id}"))?;
        ensure!(
            task["slot_id"] == account["principal_id"] && task["queue"] == account["queue"],
            "TASK_NOT_FOUND"
        );
        if name == "claim_task"
            && phase(&task) == "claimed_by_model"
            && task["provider"] == "gemini_web"
        {
            web_recovery::authorize(tx, principal, &account, &task)?;
        }
        if name == "claim_task" && phase(&task) == "claimed_by_model" && task["provider"] == "dot" {
            ensure!(
                account["provider"] == "dot"
                    && principal["principal_id"] == task["slot_id"]
                    && task["queue"]
                        .as_str()
                        .is_some_and(|queue| !queue.is_empty())
                    && principal
                        .get("queue")
                        .is_none_or(|queue| queue == &task["queue"]),
                "TASK_NOT_FOUND"
            );
        }
        Ok(task)
    };
    if name == "get_task" {
        return app.read(|tx| Ok(json!({"task":external(&load(tx)?)})));
    }
    if matches!(
        name,
        "workspace_read_chunk" | "workspace_read_image" | "workspace_list"
    ) {
        let snapshot = app.read(|tx| {
            let snapshot = load(tx)?;
            check_lease(&snapshot, args, clock())?;
            Ok(snapshot)
        })?;
        let (answer, effect) = workspace::read_with_effect(app, &snapshot, name, args)?;
        io::finish_read(app, &answer, input_size, effect, |tx| {
            let task = load(tx)?;
            let at = clock();
            check_lease(&task, args, at)?;
            ensure!(
                task["lease_generation"] == snapshot["lease_generation"],
                "LEASE_INVALID"
            );
            Ok((task, at))
        })?;
        return Ok(answer);
    }
    let apply = |tx: &mut Tx<'_>| {
        let mut task = load(tx)?;
        let admitted_at = clock();
        if name != "claim_task" {
            lease_valid(&task, args)?;
            if name == "complete_task" && phase(&task) == "completed" {
                ensure!(
                    task["result_hash"] == finish_digest(args)?,
                    "RESULT_CONFLICT"
                );
                return Ok(complete_view(&task));
            }
            ensure!(
                phase(&task) == "claimed_by_model"
                    && task["lease_expires_at"].as_u64().unwrap_or(0) > admitted_at,
                "LEASE_EXPIRED"
            );
        }
        task["revision"] = json!(task["revision"].as_u64().unwrap_or(0) + 1);
        let answer = match name {
            "claim_task" => grant(app, &mut task, args, admitted_at)?,
            "heartbeat_task" | "report_progress" => {
                record_runtime(&mut task, args);
                let at = clock();
                let mut deadline = lease_deadline(at, &task, args);
                if args["lease_seconds"].is_null() {
                    deadline = deadline.max(task["lease_expires_at"].as_u64().unwrap_or_default());
                }
                io::explicit_renew(&mut task, at, deadline);
                task["last_heartbeat_at"] = json!(at);
                queued::reset_stalled_on_activity(tx, &task, at)?;
                if name == "report_progress" {
                    let summary = text(args, "summary")?;
                    ensure!(summary.len() <= 8192, "INVALID_ARGUMENT");
                    task["progress"] = json!({"summary":summary,"percent":args["percent"],"at":at});
                }
                task["lease_expires_at"] = json!(deadline);
                task["reminders"] = json!(0);
                let mut report = json!({"ok":true,"pending_steers":pending(&mut task,args,name == "heartbeat_task")?,"lease_expires_at":task["lease_expires_at"]});
                if name == "heartbeat_task" {
                    report["task"] = external(&task);
                }
                report
            }
            "complete_task" => {
                ensure!(!args["result"].is_null(), "INVALID_ARGUMENT");
                record_runtime(&mut task, args);
                workspace::finish(app, tx, &mut task, args)?;
                task["result"] = args["result"].clone();
                task["result_id"] = json!(uid("result_"));
                task["result_hash"] = json!(finish_digest(args)?);
                task["internal_phase"] = json!("completed");
                task["status"] = json!("completed");
                task["completed_at"] = json!(now());
                complete_view(&task)
            }
            "release_task" => {
                let cause = &args["error"];
                if let Some(items) = args.get("partial_artifacts") {
                    ensure!(
                        items
                            .as_array()
                            .is_some_and(|entries| entries.len() <= 1024),
                        "INVALID_ARGUMENT partial_artifacts"
                    );
                    task["partial_artifacts"] = items.clone();
                }
                record_runtime(&mut task, args);
                let rate_limited = cause["code"] == 429
                    || cause["code"] == "RATE_LIMITED"
                    || cause["code"] == "QUOTA_EXHAUSTED"
                    || cause == "429";
                if rate_limited {
                    let delay = args["delay_seconds"]
                        .as_u64()
                        .unwrap_or(300)
                        .clamp(60, 86400);
                    let until = admitted_at.saturating_add(1000 * delay);
                    let key = format!("acct:{}", text(&task, "slot_id")?);
                    let mut account = tx.require(&key)?;
                    queued::record_cooldown(&mut account, until);
                    task["cooldown_until"] = account["cooldown_until"].clone();
                    tx.put(&key, &account)?;
                }
                task["internal_phase"] = json!("failed");
                task["status"] = json!("failed");
                task["completed_at"] = json!(now());
                task["error"] = StopReason::release_record(cause);
                if task["error"]["reason_code"] == "RUNTIME_MISMATCH" {
                    task["runtime_mismatch"] = json!(true);
                }
                json!({"task":external(&task)})
            }
            "workspace_write_chunk" | "workspace_commit_artifact" => {
                let permit = io::Permit::new(&task, admitted_at)?;
                let (answer, effect) =
                    workspace::write_with_effect(app, tx, &mut task, name, args, &|effect| {
                        permit.check(effect, clock())
                    })?;
                permit.record(&mut task, effect, clock());
                answer
            }
            _ => bail!("UNKNOWN_TOOL"),
        };
        account_io(&mut task, input_size, &answer)?;
        tx.save_task(&task)?;
        Ok(answer)
    };
    if matches!(
        name,
        "workspace_write_chunk" | "workspace_commit_artifact" | "complete_task"
    ) {
        app.file_write(Some(id), apply)
    } else {
        app.write(apply)
    }
}

pub fn maintain(app: &App) -> Result<()> {
    maintain_with_clock(app, now)
}

fn maintain_with_clock(app: &App, clock: impl Fn() -> u64) -> Result<()> {
    let at = clock();
    let due = app.read(|tx| {
        let tasks = tx.active_tasks()?;
        let mut due = runner::needs_tick(app, tx, &tasks, at)?
            || crate::local::reroute::can_redistribute(app, tx, &tasks, at)?;
        for task in &tasks {
            due |= claim_deadline(app, task).is_some_and(|deadline| at >= deadline)
                || (phase(task) == "queued" && queued::notification_due(task, at))
                || (phase(task) == "claimed_by_model" && lease_elapsed(task, at));
        }
        Ok(due)
    })?;
    if !due {
        return Ok(());
    }
    let assignment_lane = app.try_assignment_lane();
    app.write(|tx| {
        let epoch = clock();
        let mut tasks = tx.active_tasks()?;
        runner::tick_with_tasks(app, tx, &mut tasks, epoch)?;
        for task in &mut tasks {
            if tx.file_busy(task) {
                continue;
            }
            if claim_deadline(app, task).is_some_and(|deadline| epoch >= deadline) {
                task["internal_phase"] = json!("expired");
                task["error"] = json!({"code":"UNCLAIMED"});
                task["completed_at"] = json!(epoch);
                task["revision"] = json!(task["revision"].as_u64().unwrap_or(0) + 1);
                queued::record_unclaimed(tx, task, epoch)?;
                tx.save_task(task)?;
                continue;
            }
            if phase(task) == "queued" {
                queued::notify_if_due(tx, task, epoch)?;
                continue;
            }
            if !active(task) || phase(task) != "claimed_by_model" {
                continue;
            }
            let Some(deadline) = task["lease_expires_at"].as_u64() else {
                continue;
            };
            if epoch >= deadline {
                queued::record_stalled(tx, task, epoch)?;
                task["internal_phase"] = json!("expired");
                let (code, message) = StopReason::expiry(task).description();
                task["error"] = json!({"code":code,"message":message});
                task["completed_at"] = json!(epoch);
                task["revision"] = json!(task["revision"].as_u64().unwrap_or(0) + 1);
                tx.save_task(task)?;
            }
        }
        if assignment_lane.is_some() {
            crate::local::reroute::redistribute(app, tx, &mut tasks, epoch)?;
        }
        Ok(())
    })
}
