use super::pool::Pool;
use super::revise;
use crate::lifecycle::claim_deadline;
use crate::{App, Tx, ident, ledger::ASSIGNMENT_COUNTER, now, phase, text};
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

fn blocked_slot(task: &Value) -> Option<&str> {
    if task["provider"] == "gemini_web" && phase(task) == "unknown_needs_reconcile" {
        task["slot_id"].as_str()
    } else {
        None
    }
}

fn fresh_slot(task: &Value) -> Option<&str> {
    let model = task["model"].as_str()?;
    let supported = task["provider"] == "gemini_web"
        && crate::gemini::canonical(model).is_some()
        && match (task["mode"].as_str(), &task["effort"]) {
            (Some("task" | "chat"), Value::Null) => true,
            (Some("chat"), Value::String(effort)) => crate::gemini::effort(effort),
            _ => false,
        };
    if !supported
        || phase(task) != "queued"
        || task["message_seq"] != 0
        || task["lease_generation"] != 0
        || !task["send_permitted_at"].is_null()
        || !task["claimed_at"].is_null()
        || !task["lease_expires_at"].is_null()
        || !task["runner_id"].is_null()
        || !task["runner_last_dispatch_seq"].is_null()
        || !task["claim_token_hint"].is_null()
        || !task["lease_hash"].is_null()
        || !task["retry_unclaimed_generation"].is_null()
        || task["retry_count"].as_u64().unwrap_or_default() != 0
        || task["reroute_count"].as_u64().unwrap_or_default() >= 2
        || !(task["runner_gates"].is_null()
            || task["runner_gates"]
                .as_object()
                .is_some_and(|gates| gates.is_empty()))
        || !(task["steers"].is_null() || task["steers"].as_array().is_some_and(Vec::is_empty))
    {
        return None;
    }
    task["slot_id"].as_str().filter(|slot| ident(slot))
}

pub(super) fn account_closed(account: &Value, at: u64) -> bool {
    account["provider"] == "gemini_web"
        && (account["enabled"] == false
            || account["cooldown_until"].as_u64().unwrap_or_default() > at)
}

fn deadline_too_close(app: &App, task: &Value, at: u64) -> bool {
    claim_deadline(app, task).is_some_and(|deadline| deadline.saturating_sub(at) == 0)
}

fn waiting(
    app: &App,
    tx: &Tx<'_>,
    tasks: &[Value],
    only: Option<&str>,
    at: u64,
) -> Result<Vec<usize>> {
    let blocked: BTreeSet<_> = tasks.iter().filter_map(blocked_slot).collect();
    let mut accounts = BTreeMap::<&str, Option<Value>>::new();
    let mut rows = Vec::new();
    for (index, task) in tasks.iter().enumerate() {
        let Some(slot) = fresh_slot(task) else {
            continue;
        };
        if only.is_some_and(|source| source != slot)
            || tx.file_busy(task)
            || deadline_too_close(app, task, at)
        {
            continue;
        }
        let account = match accounts.entry(slot) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(tx.get(&format!("acct:{slot}"))?)
            }
        };
        let Some(account) = account.as_ref().filter(|account| {
            account["provider"] == task["provider"] && account["queue"] == task["queue"]
        }) else {
            continue;
        };
        if account_closed(account, at) || blocked.contains(slot) {
            rows.push(index);
        }
    }
    Ok(rows)
}

fn route(task: &Value) -> Result<([(&str, String); 1], u64)> {
    let provider = text(task, "provider")?;
    let model = text(task, "model")?;
    let units = task["subagent_count"].as_u64().unwrap_or(1).max(1);
    Ok(([(provider, model.to_owned())], units))
}

fn routing_pool<'config>(app: &'config App, tx: &Tx<'_>, at: u64) -> Result<Pool<'config>> {
    let mut pool = Pool::load_at(app, tx, at, |_| {})?;
    pool.accounts.retain(|account| {
        account["provider"] == "gemini_web"
            && account["queue"].as_str().is_some_and(ident)
            && account["hard_cap"].as_u64().is_some_and(|cap| cap > 0)
    });
    pool.restrict_routes(tx, true);
    Ok(pool)
}

pub(crate) fn can_redistribute(app: &App, tx: &Tx<'_>, tasks: &[Value], at: u64) -> Result<bool> {
    let waiting = waiting(app, tx, tasks, None, at)?;
    if waiting.is_empty() {
        return Ok(false);
    }
    let pool = routing_pool(app, tx, at)?;
    for index in waiting {
        let task = &tasks[index];
        let (route, units) = route(task)?;
        if pool
            .choose_where(&route, units, task["effort"].as_str(), false, |slot| {
                task["slot_id"] != slot
            })
            .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn redistribute_slot(app: &App, tx: &mut Tx<'_>, slot: &str) -> Result<()> {
    let mut tasks = Vec::new();
    for (key, _) in tx.scan("active:")? {
        if let Some(task) = tx.get(&format!("task:{}", &key[7..]))?
            && task["slot_id"] == slot
        {
            tasks.push(task);
        }
    }
    redistribute_waiting(app, tx, &mut tasks, Some(slot), now())
}

pub(crate) fn redistribute(
    app: &App,
    tx: &mut Tx<'_>,
    tasks: &mut [Value],
    at: u64,
) -> Result<()> {
    redistribute_waiting(app, tx, tasks, None, at)
}

fn redistribute_waiting(
    app: &App,
    tx: &mut Tx<'_>,
    tasks: &mut [Value],
    only: Option<&str>,
    at: u64,
) -> Result<()> {
    let mut waiting = waiting(app, tx, tasks, only, at)?;
    if waiting.is_empty() {
        return Ok(());
    }
    waiting.sort_unstable_by_key(|index| tasks[*index]["cursor"].as_u64().unwrap_or_default());
    let mut pool = routing_pool(app, tx, at)?;
    let mut assigned = tx
        .get(ASSIGNMENT_COUNTER)?
        .and_then(|value| value.as_u64())
        .unwrap_or_default();
    for index in waiting {
        let task = &mut tasks[index];
        if deadline_too_close(app, task, at) {
            continue;
        }
        let (route, units) = route(task)?;
        let Ok((mut target, cohort)) =
            pool.choose_where(&route, units, task["effort"].as_str(), false, |slot| {
                task["slot_id"] != slot
            })
        else {
            continue;
        };
        let slot = text(&target, "principal_id")?;
        if task["slot_id"] == slot {
            continue;
        }
        tx.ensure_slot_alias(route[0].0, slot)?;
        task["slot_id"] = json!(slot);
        task["queue"] = json!(text(&target, "queue")?);
        let reroutes = task["reroute_count"]
            .as_u64()
            .unwrap_or_default()
            .saturating_add(1);
        task["reroute_count"] = json!(reroutes);
        assigned = assigned
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("LEDGER_FULL"))?;
        task["assigned_seq"] = json!(assigned);
        let key = format!("acct:{slot}");
        target["last_assigned_seq"] = json!(assigned);
        tx.put(&key, &target)?;
        tx.put(ASSIGNMENT_COUNTER, &json!(assigned))?;
        revise(task)?;
        tx.save_task(task)?;
        pool.record_assignment(tx, task, cohort)?;
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct QueueHints(Option<BTreeMap<String, usize>>);

impl QueueHints {
    pub(super) fn annotate(&mut self, tx: &Tx<'_>, task: &mut Value) -> Result<()> {
        let Some(slot) = blocked_slot(task) else {
            return Ok(());
        };
        if self.0.is_none() {
            let mut counts = BTreeMap::new();
            for (key, _) in tx.scan("active:")? {
                if let Some(row) = tx.get(&format!("task:{}", &key[7..]))?
                    && row["provider"] == "gemini_web"
                    && phase(&row) == "queued"
                    && let Some(source) = row["slot_id"].as_str()
                {
                    *counts.entry(source.to_owned()).or_default() += 1;
                }
            }
            self.0 = Some(counts);
        }
        if let Some(&count) = self.0.as_ref().and_then(|counts| counts.get(slot)) {
            task["blocked_same_slot"] = json!(count);
            task["blocked_hint"] = json!(format!("发送结果待核，勿重发；阻塞同槽 {count} 单"));
        }
        Ok(())
    }
}
