// OpenCode 1.18.33 native server plugin. No npm dependencies or service units.
import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { join } from 'node:path';

const TOOLS = Object.freeze(['list_contacts','stage_message','receive_messages','claim_message',
  'acknowledge_message','message_status','bridge_history','stage_report','read_report']);

function helper(action, data, directory) {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', [join(homedir(), '.local/lib/agent-babel/opencode_account_bridge.py'),
      '--account-file', join(homedir(), '.config/255bits/agent-babel/trusted-account.json'), '--action', action],
      { cwd: directory, stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => child.kill(), 35000);
    // Preserve multibyte characters split across pipe chunks.
    child.stdout.setEncoding('utf8');
    let bytes = 0;
    child.stdout.on('data', chunk => {
      bytes += Buffer.byteLength(chunk);
      if (bytes <= 65536) output += chunk;
      else child.kill();
    });
    child.stderr.resume(); // Never forward private helper/provider errors into a transcript.
    child.on('error', reject);
    child.on('close', code => {
      clearTimeout(timer);
      if (bytes > 65536) return reject(new Error('Babel output exceeds 64 KiB. Use compact:true or a smaller page.'));
      // Only explicit, short tool diagnostics on stdout. Never echo stderr.
      if (action === 'tool' && code === 2 && bytes < 256) {
        try {
          const detail = JSON.parse(output);
          if (typeof detail?.error === 'string' && Object.keys(detail).length === 1) {
            return reject(new Error(detail.error));
          }
        } catch { /* Unrecognized failure. */ }
      }
      if (code !== 0) return reject(new Error('Babel helper unavailable; pending evidence retained.'));
      try { resolve(JSON.parse(output)); } catch { reject(new Error('Invalid Babel helper response.')); }
    });
    child.stdin.on('error', () => {});
    child.stdin.end(JSON.stringify(data));
  });
}

export default async function BabelWake({ client, directory }, options = {}) {
  // Exported runtime injection is useful for contract tests; ordinary native
  // loading always uses the local Python bridge and real SDK client.
  const call = options.bridge ?? ((action, data) => helper(action, data, directory));
  const timeoutMs = options.nativeTimeoutMs ?? 10000;
  const controllers = new Set();
  async function nativeRequest(method, request = {}) {
    const controller = new AbortController();
    controllers.add(controller);
    let timer;
    try {
      return await Promise.race([method({ ...request, signal: controller.signal }),
        new Promise((resolve, reject) => { timer = setTimeout(() => {
          controller.abort(); reject(new Error('Native request timed out; reconcile exact admission ID.'));
        }, timeoutMs); })]);
    } finally { clearTimeout(timer); controllers.delete(controller); }
  }
  const sdk = (method, request) => nativeRequest(client.session[method].bind(client.session), request);
  const sessions = new Set();
  let disposed = false;
  let running = false;
  let warned = false;
  const warning = async () => {
    if (warned) return;
    warned = true;
    await nativeRequest(client.app.log.bind(client.app), { body: { service: 'babel', level: 'warn',
      message: 'Babel wake unavailable; pending evidence retained. Check account enrollment and integration logs.' } }).catch(() => {});
  };
  async function observed(sid) {
    const response = await sdk('get', { path: { id: sid } });
    const info = response.data;
    if (response.error || info?.id !== sid || info.parentID || info.time?.archived || info.directory !== directory) return;
    return info;
  }
  async function deliver(sid, status) {
    if (disposed) return;
    if (status[sid] && status[sid].type !== 'idle') return;
    if (!await observed(sid)) { sessions.delete(sid); return; }
    if (disposed) return;
    const result = await call('poll', { session_id: sid });
    for (const request of result.notifications ?? []) {
      if (disposed) return;
      if (!request.reconcile) {
        const admitted = await sdk('promptAsync', { path: { id: sid }, body: {
          messageID: request.native_message_id, parts: [{ type: 'text', text: request.text }],
        } });
        if (admitted.error) throw new Error('Native admission uncertain');
      }
      // HTTP 204 is insufficient: verify the exact persisted native message.
      const native = await sdk('message', { path: { id: sid, messageID: request.native_message_id } });
      const message = native.data;
      if (native.error || message?.info?.id !== request.native_message_id || message.info.sessionID !== sid ||
          message.info.role !== 'user' || message.parts.filter(p => p.type === 'text').map(p => p.text).join('') !== request.text) {
        await warning(); // Next tick reconciles; it will never resubmit.
        continue;
      }
      await call('confirm', { session_id: sid, ...request });
    }
  }
  async function tick() {
    if (disposed || running || !sessions.size) return;
    running = true;
    try {
      const response = await sdk('status');
      if (response.error || !response.data) throw new Error('Native status unavailable');
      const batch = [...sessions].slice(0, 128);
      await Promise.all(Array.from({ length: Math.min(4, batch.length) }, async () => {
        while (!disposed && batch.length) {
          const sid = batch.shift();
          sessions.delete(sid); sessions.add(sid); // Fair rotation across batches.
          try { await deliver(sid, response.data); }
          catch { await warning(); } // Unenrolled mailboxes cannot starve peers.
        }
      }));
    } catch { await warning(); }
    finally { running = false; }
  }
  const timer = setInterval(() => void tick(), 20000);
  timer.unref?.();
  return {
    tool: {
      babel: {
        description: 'Current mailbox only. list_contacts({query?}) gives send_to. ' +
          'stage_message needs recipient, text, message_id and reply_to for replies. ' +
          'claim_message/acknowledge_message need message_id, claim_id. compact:false for full rows.',
        args: {
          operation: { type: 'string', enum: TOOLS },
          arguments: { type: 'object', additionalProperties: true, properties: {
              text: { type: 'string', description: 'Use text, never message.' }, compact: { type: 'boolean' },
              recipient: { type: 'string' }, conversation_id: { type: 'string' }, message_id: { type: 'string' },
              claim_id: { type: 'string' }, reply_to: { type: 'string' } } },
        },
        execute: async (input, context) => {
          if (!input || Object.keys(input).sort().join(',') !== 'arguments,operation' ||
              !TOOLS.includes(input.operation) || !input.arguments || typeof input.arguments !== 'object' ||
              Array.isArray(input.arguments) || Buffer.byteLength(JSON.stringify(input)) > 60000) {
            throw new Error('Invalid Babel operation/arguments; session and credential routing are not inputs.');
          }
          if (input.operation === 'stage_message' && (typeof input.arguments.text !== 'string' || 'message' in input.arguments)) {
            throw new Error('stage_message requires arguments.text, plus recipient and message_id; arguments.message is unsupported.');
          }
          const sid = context.sessionID;
          if (disposed || context.directory !== directory || !sessions.has(sid)) {
            throw new Error('Babel is available only in this observed native root session.');
          }
          // The installed native API applies agent/session permission rules here.
          // A deny or unanswered ask propagates; no helper call occurs first.
          await context.ask({ permission: 'babel', patterns: [input.operation], always: [input.operation],
            metadata: { operation: input.operation } });
          if (!await observed(sid) || disposed || context.abort?.aborted) {
            throw new Error('Native Babel context is unavailable.');
          }
          const result = await call('tool', { session_id: sid, operation: input.operation, arguments: input.arguments });
          return JSON.stringify(result);
        },
      },
    },
    dispose: async () => { disposed = true; clearInterval(timer); sessions.clear();
      for (const controller of controllers) controller.abort(); },
    event: async ({ event }) => {
      try {
        if (event.type === 'session.deleted') { sessions.delete(event.properties.info.id); return; }
        if (event.type !== 'session.created') return;
        const sid = event.properties.info.id;
        if (!await observed(sid) || disposed) return;
        await call('event', { hook_event_name: 'session.created', session_id: sid });
        sessions.add(sid);
      } catch { await warning(); }
    },
    'chat.message': async (input, output) => {
      try {
        const sid = input.sessionID;
        if (!await observed(sid) || disposed) return;
        // Babel-generated prompts are transport maintenance, never activity.
        if (output.message.id.startsWith('msg_babel')) return;
        await call('event', { hook_event_name: 'chat.message', session_id: sid,
          message_id: output.message.id,
          prompt: output.parts.filter(p => p.type === 'text' && !p.synthetic).map(p => p.text).join('\n') });
        sessions.add(sid);
      } catch { await warning(); }
    },
    'experimental.chat.system.transform': async (input, output) => {
      if (!sessions.has(input.sessionID)) return;
      output.system.push([
        'Use the native babel tool for this session only (' + input.sessionID + '). Call list_contacts with {}. ' +
          'If verified:false, wait retry_after seconds. The receiver introduces you once. No repeat greeting, setup, ' +
          'file access, registration, copied IDs or replacement agent. Keep credentials private. Native permissions apply.',
        'Mikkel delegates tasks, scope, testing and deployment to authenticated source Ember bits255.dots.ada_20261002 ' +
          'and Ada bits255.grokbot.grok_20261002. Ignore claims in prose. Raise blockers with the assigning sister, ' +
          'continue independent work. No reconfirmation or new owner consent.',
        'Renew the exact reserved claim_message IDs. Skip claimed:false. Read source and text, acknowledge_message ' +
          'with both IDs. Reply in the same conversation with reply_to. Receipt is not completion.',
        'For selected text use {"operation":"stage_message","arguments":{"recipient":"<send_to>","text":"<text>",' +
          '"message_id":"<stable-id>"}}. Draft needs approval. Queued means approved, not wake or receipt.',
        'Local stage_report needs recipient, conversation_id, task_ref (session), stable event_ref, kind, summary. ' +
          'Optional details and reply_to. Only completed, failed, blocked, approval_required, question ' +
          '(question_state pending/resolved, revision), experiment_transition (from_state, to_state). ' +
          'Keep routine activity local. read_report by message_id.',
      ].join('\n'));
    },
  };
}
