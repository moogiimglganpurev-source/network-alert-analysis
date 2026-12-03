import os
import json
import time
import secrets
import sqlite3
import logging
import threading
from pathlib import Path
from contextlib import contextmanager, asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Header, HTTPException, Depends
from pydantic import BaseModel, Field
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / '.env')

import native_agent_graph_control as controlled_agent
from native_agent_graph_control import run, MAX_ALLOWED_CALLS, MAX_ALLOWED_TURNS, MAX_PLANNING_TURNS
from librenms_client import get_active_alerts

WEBHOOK_TOKEN = os.environ.get('WEBHOOK_TOKEN', '')
if not WEBHOOK_TOKEN:
    raise RuntimeError('WEBHOOK_TOKEN missing in .env')

# Match the tested native agent's default: thinking enabled. No static tool routing.
ALERT_THINK = os.getenv('ALERT_AGENT_THINK', 'true').strip().lower()
if ALERT_THINK not in ('true', 'false', '1', '0'):
    raise RuntimeError('ALERT_AGENT_THINK must be true or false')
ALERT_THINK = ALERT_THINK in ('true', '1')
ALERT_MAX_CALLS = int(os.getenv('ALERT_AGENT_MAX_CALLS', '10'))
if not 1 <= ALERT_MAX_CALLS <= MAX_ALLOWED_CALLS:
    raise RuntimeError(f'ALERT_AGENT_MAX_CALLS must be 1–{MAX_ALLOWED_CALLS}')

ALERT_MAX_TURNS = int(os.getenv('ALERT_AGENT_MAX_TURNS', str(MAX_PLANNING_TURNS)))
if not 1 <= ALERT_MAX_TURNS <= MAX_ALLOWED_TURNS:
    raise RuntimeError(f'ALERT_AGENT_MAX_TURNS must be 1–{MAX_ALLOWED_TURNS}')

DATA_DIR = BASE_DIR / 'data'
DATA_DIR.mkdir(mode=0o700, exist_ok=True)
DB_PATH = DATA_DIR / 'diagnostics.db'
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger('alert-worker')
stop_event = threading.Event()


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def database():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    with database() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uid TEXT NOT NULL,
            device_id INTEGER NOT NULL,
            rule_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            received_at TEXT,
            started_at TEXT,
            finished_at TEXT,
            result TEXT,
            error TEXT,
            UNIQUE(device_id, rule_id, uid)
        )''')
        db.execute("CREATE TABLE IF NOT EXISTS alert_control (id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL)")
        db.execute("INSERT OR IGNORE INTO alert_control VALUES (1,1)")
        db.execute("UPDATE jobs SET status='cancelled', finished_at=? WHERE status='cancelling'", (now(),))
        db.execute("UPDATE jobs SET status='pending', started_at=NULL WHERE status='running'")


class AlertPayload(BaseModel):
    uid: str = Field(min_length=1, max_length=100)
    device_id: int = Field(ge=0)
    rule_id: int = Field(ge=0)
    state: int


def authenticate(x_webhook_token: str = Header(default='')):
    if not secrets.compare_digest(x_webhook_token.encode(), WEBHOOK_TOKEN.encode()):
        raise HTTPException(status_code=401, detail='Invalid webhook token')


def finish_job(job_id, status, result=None, error=None):
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT status FROM jobs WHERE id=?',(job_id,)).fetchone()
        if row and row['status']=='cancelling': status,error='cancelled','Cancelled by operator'
        db.execute('''UPDATE jobs SET status=?, finished_at=?, result=?, error=?
                      WHERE id=?''', (
            status, now(),
            json.dumps(result, ensure_ascii=False, default=str) if result is not None else None,
            error, job_id
        ))


def alert_context(alert, job):
    # Send a bounded event snapshot, not unrestricted raw LibreNMS objects.
    ctx = {k: alert.get(k) for k in ('id', 'device_id', 'rule_id', 'name', 'severity', 'state', 'timestamp', 'hostname', 'sysName')}
    ctx.update(device_id=job['device_id'], rule_id=job['rule_id'], uid=job['uid'], received_at=job['received_at'])
    for key in ('rule', 'details', 'faults', 'msg'):
        if alert.get(key) is not None:
            value = alert[key]
            if not isinstance(value, str):
                value = json.dumps(value, ensure_ascii=False, default=str)
            ctx[key] = value[:2000]
            if len(value) > 2000:
                ctx[key + '_truncated'] = True
    return ctx


def resolve_event(matches, job):
    """Investigate matching device/rule records together; never guess an alert ID."""
    contexts = [alert_context(a, job) for a in matches]
    ids = set()
    invalid_id = False
    for ctx in contexts:
        try:
            value = int(ctx['id'])
            if value <= 0:
                raise ValueError('invalid alert ID')
            ids.add(value)
        except (TypeError, ValueError):
            invalid_id = True
    if len(contexts) == 1 and len(ids) == 1 and not invalid_id:
        event = contexts[0]
        event['id'] = next(iter(ids))
        return event
    event = {k: job[k] for k in ('device_id', 'rule_id', 'uid', 'received_at')}
    event['id'] = next(iter(ids)) if len(ids) == 1 and not invalid_id else None
    event['candidate_alert_ids'] = sorted(ids)
    event['matching_records'] = len(contexts)
    event['candidate_records'] = contexts[:8]
    event['candidate_records_truncated'] = len(contexts) > 8
    for key in ('name', 'hostname', 'sysName', 'severity'):
        values = {str(c[key]) for c in contexts if c.get(key) is not None}
        if len(values) == 1:
            event[key] = next(iter(values))
    event['match_warning'] = (
        'Multiple or unidentified records match the webhook device/rule. '
        'Investigate the device/rule as a group; do not claim an individual '
        'alert was identified unless the evidence proves it. Webhook uid is '
        'not assumed to be a LibreNMS alert ID.'
    )
    return event


def build_report(job, event, result, started):
    evidence = result.get('evidence') or []
    successful = [e for e in evidence if e.get('status') == 'success']
    diagnostic_successful = [e for e in successful if e.get('tool') not in ('get_devices', 'get_monitoring_devices')]
    skipped = result.get('skipped') or []
    answer = str(result.get('answer') or '').strip()
    error = str(result.get('error') or '').strip()
    # An LLM narrative is not an independently validated structured diagnosis.
    # Preserve it intact for the existing dashboard, without inventing a
    # confirmed root cause or a confidence score.
    limitations = ['AI-ийн тайланг автоматаар үнэн зөв гэж баталгаажуулаагүй. Root cause болон confidence-ийг тусад нь үнэлээгүй.']
    if event.get('match_warning'):
        limitations.append(event['match_warning'])
    if event.get('candidate_records_truncated'):
        limitations.append('Only the first eight matching alert records were passed to the agent.')
    if not diagnostic_successful:
        limitations.append('Амжилттай diagnostic tool нотолгоо байхгүй.')
    for e in evidence:
        if e.get('status') != 'success':
            limitations.append(f"{e.get('id')}: {e.get('tool')} — {e.get('error') or 'tool failed'}")
        elif e.get('truncated'):
            limitations.append(f"{e.get('id')}: tool output truncated")
        if e.get('warning'):
            limitations.append(f"{e.get('id')}: {e['warning']}")
    if skipped:
        limitations.append(f'{len(skipped)} tool call(s) skipped due to budget.')
    if error:
        limitations.append(error)
    done = bool(answer and not error and diagnostic_successful)
    monitoring = [e for e in evidence if e.get('source') != 'live SSH' and 'command' not in e]
    # Keep every tool record in the dashboard-compatible list; also preserve
    # its original structured contents in native_evidence.
    display = []
    for e in evidence:
        item = dict(e)
        if not item.get('output'):
            item['output'] = json.dumps(e.get('data'), ensure_ascii=False, default=str, indent=2) if 'data' in e else str(e.get('error') or '')
        display.append(item)
    report = {
        'job_id': job['id'], 'alert_id': event['id'], 'alert_name': event.get('name') or 'Network alert',
        'device_id': job['device_id'], 'device_name': event.get('sysName') or event.get('hostname') or f"Device #{job['device_id']}",
        'tool_calls': len(evidence), 'successful_tools': len(successful), 'diagnostic_successful_tools': len(diagnostic_successful), 'skipped_tools': len(skipped),
        'stop_reason': error or ('Model returned final answer' if answer else 'No final answer'),
        'duration_seconds': round(time.perf_counter() - started, 2),
        'agent': 'native_agent_graph_v4', 'answer': answer, 'model_turns': result.get('turn'),
        'diagnosis': {'status': 'agent_report' if done else 'inconclusive', 'confidence': 'not_assessed',
                      'root_cause': answer or 'Бүрэн онош гараагүй. Цуглуулсан нотолгоог шалгана уу.',
                      'recommendations': ['AI-ийн тайлан дахь зөвлөмжийг шалгана уу.'] if answer else [],
                      'limitations': limitations, 'evidence_ids': [e['id'] for e in successful if 'id' in e]},
        'monitoring_evidence': {'alert_event': event, 'identity_metadata': result.get('metadata', {}), 'tool_results': monitoring},
        'ssh_evidence': display, 'native_evidence': evidence, 'skipped_evidence': skipped,
    }
    return report, done


def process_job(job):
    job_id = job['id']
    started = time.perf_counter()
    logger.info('[START] Job=%s Device=%s Rule=%s', job_id, job['device_id'], job['rule_id'])
    try:
        matches = [a for a in get_active_alerts()
                   if str(a.get('device_id')) == str(job['device_id'])
                   and str(a.get('rule_id')) == str(job['rule_id'])]
        if not matches:
            finish_job(job_id, 'skipped', error='Alert is no longer active')
            logger.info('[SKIPPED] Job=%s', job_id)
            return
        event = resolve_event(matches, job)
        logger.info('[ALERT] ID=%s Name=%s Matches=%s Candidates=%s', event['id'], event.get('name'), len(matches), event.get('candidate_alert_ids', []))
        if event.get('match_warning'):
            logger.warning('[ALERT GROUP] Job=%s Device=%s Rule=%s; investigating matching records together', job_id, job['device_id'], job['rule_id'])
        logger.info('[AGENT] native_agent_graph_v4; think=%s; budget=%s (waiting for shared agent lock if busy)', ALERT_THINK, ALERT_MAX_CALLS)
        question = (
            'Investigate the supplied LibreNMS alert autonomously. Use appropriate read-only tools '
            'to establish the affected device, verify the condition, and investigate the cause. '
            'Use exact evidence IDs for observations. Treat poll data and SSH results separately. '
            'If evidence is insufficient or conflicting, say so rather than guessing. '
            'Answer in English, concisely, with observations, likely root cause (or inconclusive), '
            'recommended remediation and limitations. Do not modify device configuration.'
        )
        def cancelled():
            with database() as db:
                row=db.execute("SELECT status FROM jobs WHERE id=?",(job_id,)).fetchone()
                return row is None or row[0]=="cancelling"
        controlled_agent.cancel_check=cancelled
        result = run(question, think=ALERT_THINK, alert=event, max_calls=ALERT_MAX_CALLS, max_turns=ALERT_MAX_TURNS)
        report, done = build_report(job, event, result, started)
        if done:
            finish_job(job_id, 'completed', result=report)
            logger.info('[COMPLETED] Job=%s Duration=%s sec', job_id, report['duration_seconds'])
        else:
            reason = str(result.get('error') or ('No successful diagnostic evidence' if not report['diagnostic_successful_tools'] else 'No final answer'))[:300]
            finish_job(job_id, 'failed', result=report, error=reason)
            logger.warning('[INCOMPLETE] Job=%s Error=%s', job_id, reason)
    except Exception as e:
        # Keep full traceback in the server terminal for troubleshooting; do not
        # persist arbitrary exception text (which may contain sensitive details).
        finish_job(job_id, 'failed', error=type(e).__name__)
        logger.exception('[FAILED] Job=%s Error=%s', job_id, type(e).__name__)
    finally:
        controlled_agent.cancel_check=lambda: False


def worker():
    logger.info('Automatic alert worker started')
    while not stop_event.is_set():
        try:
            with database() as db:
                db.execute('BEGIN IMMEDIATE')
                enabled=db.execute("SELECT enabled FROM alert_control WHERE id=1").fetchone()[0]
                job = db.execute("SELECT * FROM jobs WHERE status='pending' ORDER BY id LIMIT 1").fetchone() if enabled else None
                if job:
                    db.execute("UPDATE jobs SET status='running', started_at=?, finished_at=NULL, error=NULL WHERE id=?", (now(), job['id']))
            if job:
                process_job(dict(job))
            else:
                stop_event.wait(2)
        except Exception as e:
            logger.exception('Worker error: %s', type(e).__name__)
            stop_event.wait(5)


@asynccontextmanager
async def lifespan(app):
    init_db()
    stop_event.clear()
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop_event.set()


app = FastAPI(title='Network Agentic AI', version='6.0.1', lifespan=lifespan)


@app.get('/health')
def health():
    return {'status': 'ok', 'service': 'Automatic Alert Diagnosis', 'agent': 'native_agent_graph_v4', 'think': ALERT_THINK, 'max_calls': ALERT_MAX_CALLS, 'max_turns': ALERT_MAX_TURNS}


@app.post('/webhook/librenms', status_code=202, dependencies=[Depends(authenticate)])
def receive_alert(alert: AlertPayload):
    # LibreNMS test notifications may use zero-valued IDs.
    if alert.rule_id == 0 or alert.device_id == 0:
        logger.info('[TEST] LibreNMS test notification received')
        return {'status': 'test_ok', 'reason': 'Test notification; no diagnosis queued'}
    if alert.state != 1:
        return {'status': 'ignored', 'reason': 'Not a new active alert'}
    with database() as db:
        cursor = db.execute('''INSERT OR IGNORE INTO jobs
            (uid, device_id, rule_id, status, received_at)
            VALUES (?, ?, ?, 'pending', ?)''', (alert.uid, alert.device_id, alert.rule_id, now()))
        inserted = cursor.rowcount == 1
        job = db.execute('SELECT id FROM jobs WHERE device_id=? AND rule_id=? AND uid=?',
                         (alert.device_id, alert.rule_id, alert.uid)).fetchone()
    return {'status': 'accepted' if inserted else 'duplicate', 'job_id': job['id']}


@app.get('/jobs', dependencies=[Depends(authenticate)])
def get_jobs():
    with database() as db:
        rows = db.execute('''SELECT id, uid, device_id, rule_id, status,
            received_at, started_at, finished_at, error FROM jobs
            ORDER BY id DESC LIMIT 100''').fetchall()
    return {'jobs': [dict(row) for row in rows]}


@app.get('/jobs/{job_id}', dependencies=[Depends(authenticate)])
def get_job(job_id: int):
    with database() as db:
        job = db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
    if job is None:
        raise HTTPException(status_code=404, detail='Job not found')
    data = dict(job)
    if data['result']:
        data['result'] = json.loads(data['result'])
    return data
