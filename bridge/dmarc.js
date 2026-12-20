// DMARC aggregate reports (RFC 7489 appendix C): reception over LMTP,
// parsing, classification against the hosts allowed to send our mail, and
// alerts when our own mail fails.
//
// Everything here handles mail from strangers: anyone can send to the report
// address, so sizes are capped before and after decompression, the XML
// parser knows nothing about entities or DTDs, and a message that isn't a
// report for one of our domains is accepted and dropped (rejecting it would
// bounce to a sender address that is likely forged).

const net = require('net')
const zlib = require('zlib')
const dns = require('dns')
const os = require('os')
const { norm } = require('./store')

const MAX_MESSAGE = 10 * 1024 * 1024   // bytes of raw message accepted over LMTP
const MAX_XML = 32 * 1024 * 1024       // bytes of decompressed report XML
const MAX_RECORDS = 20000              // rows in one report
const MAX_MIME_DEPTH = 8
const MAX_MIME_PARTS = 64

class NotAReport extends Error {}

// ── MIME ─────────────────────────────────────────────────────
// Just enough to find report attachments: headers, nested multiparts and
// the base64 / quoted-printable transfer encodings. Bodies are handled as
// latin1 strings so every byte survives until it's decoded.

function splitHeaders(text) {
  const m = /\r?\n\r?\n/.exec(text)
  const head = m ? text.slice(0, m.index) : text
  const body = m ? text.slice(m.index + m[0].length) : ''
  const headers = {}
  for (const line of head.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/)) {
    const i = line.indexOf(':')
    if (i <= 0) continue
    const name = line.slice(0, i).trim().toLowerCase()
    if (!(name in headers)) headers[name] = line.slice(i + 1).trim()
  }
  return { headers, body }
}

// "multipart/mixed; boundary="x"" → { type: 'multipart/mixed', params: { boundary: 'x' } }
function parseHeaderValue(value) {
  const [type, ...rest] = String(value || '').split(';')
  const params = {}
  for (const p of rest) {
    const i = p.indexOf('=')
    if (i <= 0) continue
    params[p.slice(0, i).trim().toLowerCase()] = p.slice(i + 1).trim().replace(/^"(.*)"$/, '$1')
  }
  return { type: type.trim().toLowerCase(), params }
}

function decodeTransfer(body, encoding) {
  switch (String(encoding || '').trim().toLowerCase()) {
    case 'base64':
      return Buffer.from(body.replace(/[^A-Za-z0-9+/=]/g, ''), 'base64')
    case 'quoted-printable':
      return Buffer.from(body
        .replace(/=\r?\n/g, '')
        .replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))), 'latin1')
    default:
      return Buffer.from(body, 'latin1')
  }
}

function splitMultipart(body, boundary) {
  const delim = '--' + boundary
  const parts = []
  let cur = null
  for (const line of body.split(/\r?\n/)) {
    if (line.startsWith(delim)) {
      const tail = line.slice(delim.length)
      if (tail.trim() === '') { if (cur) parts.push(cur.join('\r\n')); cur = []; continue }
      if (tail.startsWith('--') && tail.slice(2).trim() === '') { if (cur) parts.push(cur.join('\r\n')); cur = null; break }
    }
    if (cur) cur.push(line)
  }
  if (cur) parts.push(cur.join('\r\n'))
  return parts
}

// Decoded bodies of every leaf part, depth-first
function leafParts(text, depth = 0, out = []) {
  if (depth > MAX_MIME_DEPTH || out.length >= MAX_MIME_PARTS) return out
  const { headers, body } = splitHeaders(text)
  const ct = parseHeaderValue(headers['content-type'] || 'text/plain')
  if (ct.type.startsWith('multipart/') && ct.params.boundary) {
    for (const part of splitMultipart(body, ct.params.boundary)) leafParts(part, depth + 1, out)
  } else {
    out.push(decodeTransfer(body, headers['content-transfer-encoding']))
  }
  return out
}

// ── Compression ──────────────────────────────────────────────

// The first .xml member of a zip archive (or its only member)
function unzip(buf) {
  let eocd = -1
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 65535); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break }
  }
  if (eocd < 0) throw new NotAReport('zip without an end of central directory')
  const count = buf.readUInt16LE(eocd + 10)
  let p = buf.readUInt32LE(eocd + 16)
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new NotAReport('corrupt zip central directory')
    const method = buf.readUInt16LE(p + 10)
    const csize = buf.readUInt32LE(p + 20)
    const nameLen = buf.readUInt16LE(p + 28)
    const extraLen = buf.readUInt16LE(p + 30)
    const commentLen = buf.readUInt16LE(p + 32)
    const local = buf.readUInt32LE(p + 42)
    const name = buf.toString('utf8', p + 46, p + 46 + nameLen)
    p += 46 + nameLen + extraLen + commentLen
    if (count > 1 && !/\.xml$/i.test(name)) continue
    if (buf.readUInt32LE(local) !== 0x04034b50) throw new NotAReport('corrupt zip local header')
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28)
    const data = buf.subarray(start, start + csize)
    if (method === 0) {
      if (data.length > MAX_XML) throw new NotAReport('report too large')
      return data
    }
    if (method === 8) return zlib.inflateRawSync(data, { maxOutputLength: MAX_XML })
    throw new NotAReport(`unsupported zip compression method ${method}`)
  }
  throw new NotAReport('zip without an XML member')
}

// A report's XML, from whatever an attachment holds: gzip, zip or plain XML
function unpack(buf) {
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return zlib.gunzipSync(buf, { maxOutputLength: MAX_XML })
  }
  if (buf.length >= 4 && buf.readUInt32LE(0) === 0x04034b50) return unzip(buf)
  const head = buf.subarray(0, 512).toString('utf8').replace(/^﻿/, '').trimStart()
  if (head.startsWith('<')) return buf
  return null
}

// ── XML ──────────────────────────────────────────────────────
// Elements and their text, nothing else: attributes are skipped, namespace
// prefixes dropped, and DOCTYPEs refused, so entity tricks have no surface.

const ENTITIES = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" }
function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-z]+);/g, (m, e) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m
    }
    return ENTITIES[e] ?? m
  })
}

function parseXml(s) {
  if (/<!DOCTYPE/i.test(s)) throw new NotAReport('XML with a DOCTYPE')
  const doc = { name: '#document', children: [], text: '' }
  const stack = [doc]
  const localName = n => n.slice(n.indexOf(':') + 1)
  let i = 0
  const find = (str, from) => {
    const at = s.indexOf(str, from)
    if (at < 0) throw new NotAReport('truncated XML')
    return at
  }
  while (i < s.length) {
    const lt = s.indexOf('<', i)
    const top = stack[stack.length - 1]
    if (lt < 0) { top.text += decodeEntities(s.slice(i)); break }
    top.text += decodeEntities(s.slice(i, lt))
    if (s.startsWith('<!--', lt)) {
      i = find('-->', lt + 4) + 3
    } else if (s.startsWith('<![CDATA[', lt)) {
      const end = find(']]>', lt + 9)
      top.text += s.slice(lt + 9, end)
      i = end + 3
    } else if (s.startsWith('<?', lt)) {
      i = find('?>', lt + 2) + 2
    } else if (s[lt + 1] === '/') {
      const end = find('>', lt)
      const name = localName(s.slice(lt + 2, end).trim())
      if (stack.length < 2 || top.name !== name) throw new NotAReport(`mismatched </${name}>`)
      stack.pop()
      i = end + 1
    } else {
      const end = find('>', lt)
      const tag = s.slice(lt + 1, end)
      const selfClosing = tag.endsWith('/')
      const el = { name: localName(tag.replace(/\/$/, '').trim().split(/\s/)[0]), children: [], text: '' }
      top.children.push(el)
      if (!selfClosing) {
        if (stack.length > 32) throw new NotAReport('XML nested too deeply')
        stack.push(el)
      }
      i = end + 1
    }
  }
  if (stack.length !== 1) throw new NotAReport('unclosed XML element')
  return doc
}

const child = (el, name) => el && el.children.find(c => c.name === name)
const children = (el, name) => el ? el.children.filter(c => c.name === name) : []
const text = (el, name, max = 255) => {
  const c = child(el, name)
  return c ? c.text.trim().slice(0, max) : ''
}
const int = s => /^\d+$/.test(s) ? parseInt(s, 10) : NaN

// ── Reports ──────────────────────────────────────────────────

function parseReport(xml) {
  const doc = parseXml(xml.toString('utf8').replace(/^﻿/, ''))
  const root = child(doc, 'feedback')
  if (!root) throw new NotAReport('no <feedback> element')
  const meta = child(root, 'report_metadata')
  const range = child(meta, 'date_range')
  const pol = child(root, 'policy_published')

  const report = {
    orgName: text(meta, 'org_name'),
    orgEmail: text(meta, 'email'),
    reportId: text(meta, 'report_id'),
    begin: int(text(range, 'begin')),
    end: int(text(range, 'end')),
    domain: norm(text(pol, 'domain')),
    policy: {
      p: text(pol, 'p'), sp: text(pol, 'sp'), np: text(pol, 'np'), pct: text(pol, 'pct'),
      adkim: text(pol, 'adkim'), aspf: text(pol, 'aspf'),
    },
    records: [],
  }
  if (!report.orgName || !report.reportId) throw new NotAReport('report without org_name or report_id')
  if (!report.domain) throw new NotAReport('report without a policy domain')
  if (!(report.begin >= 0 && report.end >= report.begin)) throw new NotAReport('bad date_range')

  const recs = children(root, 'record')
  if (recs.length > MAX_RECORDS) throw new NotAReport(`report with ${recs.length} records`)
  for (const rec of recs) {
    const row = child(rec, 'row')
    const pe = child(row, 'policy_evaluated')
    const ids = child(rec, 'identifiers')
    const auth = child(rec, 'auth_results')
    const sourceIp = text(row, 'source_ip')
    const count = int(text(row, 'count'))
    if (!net.isIP(sourceIp) || !(count >= 0)) throw new NotAReport('record without a valid source_ip and count')
    report.records.push({
      sourceIp,
      count,
      disposition: text(pe, 'disposition'),
      dkim: text(pe, 'dkim'),
      spf: text(pe, 'spf'),
      headerFrom: norm(text(ids, 'header_from')),
      envelopeFrom: norm(text(ids, 'envelope_from')),
      auth: {
        dkim: children(auth, 'dkim').map(d => ({
          domain: text(d, 'domain'), selector: text(d, 'selector'), result: text(d, 'result'),
        })),
        spf: children(auth, 'spf').map(d => ({
          domain: text(d, 'domain'), scope: text(d, 'scope'), result: text(d, 'result'),
        })),
        reasons: children(pe, 'reason').map(r => ({ type: text(r, 'type'), comment: text(r, 'comment') })),
      },
    })
  }
  return report
}

// Report XML documents found in a raw message (or a bare report file)
function extractReports(raw) {
  const reports = []
  const problems = []
  // A whole message stored gzipped (dovecot's mail_compress) holds the report inside
  if (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
    try {
      const inner = zlib.gunzipSync(raw, { maxOutputLength: MAX_MESSAGE * 2 })
      if (looksLikeMessage(inner)) raw = inner
    } catch { /* left for unpack to report */ }
  }
  const payloads = looksLikeMessage(raw) ? leafParts(raw.toString('latin1')) : [raw]
  for (const part of payloads) {
    let xml
    try {
      xml = unpack(part)
    } catch (err) {
      problems.push(err.message)
      continue
    }
    if (!xml) continue
    try {
      reports.push({ report: parseReport(xml), xml })
    } catch (err) {
      if (!(err instanceof NotAReport)) throw err
      problems.push(err.message)
    }
  }
  return { reports, problems }
}

// A message starts with header lines; a bare report starts with XML or magic bytes
function looksLikeMessage(buf) {
  return /^[!-9;-~]+:/.test(buf.subarray(0, 200).toString('latin1'))
}

// ── Classification ───────────────────────────────────────────
// Per record, against the hosts allowed to send for our domains:
//   ok           authorized host, DKIM aligned pass
//   dkim-broken  authorized host, DKIM failed but SPF carried DMARC
//   failing      authorized host, DMARC failed: our own mail is being refused
//   spoofed      anyone else, DMARC failed: what enforcement is for
//   other-pass   anyone else, DMARC passed: forwarded mail that kept its
//                DKIM signature, or a sender missing from authorizedSources

const CLASSES = ['ok', 'dkim-broken', 'failing', 'spoofed', 'other-pass']

function authorizedList(sources) {
  const list = new net.BlockList()
  for (const s of sources) {
    const [addr, bits] = s.split('/')
    const family = net.isIP(addr) === 6 ? 'ipv6' : 'ipv4'
    if (!net.isIP(addr)) throw new Error(`DMARC: bad authorized source ${s}`)
    if (bits === undefined) list.addAddress(addr, family)
    else list.addSubnet(addr, parseInt(bits, 10), family)
  }
  return ip => net.isIP(ip) !== 0 && list.check(ip, net.isIP(ip) === 6 ? 'ipv6' : 'ipv4')
}

function classify(record, isAuthorized) {
  const dkim = record.dkim === 'pass'
  const spf = record.spf === 'pass'
  if (isAuthorized(record.sourceIp)) return dkim ? 'ok' : spf ? 'dkim-broken' : 'failing'
  return dkim || spf ? 'other-pass' : 'spoofed'
}

// ── Reverse DNS ──────────────────────────────────────────────
const resolver = new dns.promises.Resolver({ timeout: 2000, tries: 1 })
async function reverse(ip) {
  try {
    return (await resolver.reverse(ip))[0] || ''
  } catch {
    return ''
  }
}

// ── Published policy ─────────────────────────────────────────
// The policy in reports is what the reporter saw when it generated them, so
// it lags a DNS change by a day or more; the page shows the live record.
function parseDmarcRecord(txt) {
  if (!/^v\s*=\s*DMARC1\s*(;|$)/i.test(txt)) return null
  const tags = {}
  for (const part of txt.split(';')) {
    const m = part.match(/^\s*([a-z]+)\s*=\s*(.*?)\s*$/i)
    if (m) tags[m[1].toLowerCase()] = m[2]
  }
  return { p: tags.p || null, sp: tags.sp || null, np: tags.np || null, pct: tags.pct || null }
}

async function lookupPolicy(domain) {
  try {
    const records = (await resolver.resolveTxt(`_dmarc.${domain}`)).map(chunks => chunks.join(''))
    const found = records.map(parseDmarcRecord).filter(Boolean)
    return found.length === 1 ? found[0] : null
  } catch {
    return null
  }
}

// ── Alerts ───────────────────────────────────────────────────
// Sent over SMTP to the local postfix (port 25 from loopback is in
// mynetworks), so they're signed and filtered like any local mail.

function smtpSend({ host = '127.0.0.1', port = 25, from, to, subject, body }) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, host)
    sock.setTimeout(30000, () => sock.destroy(new Error('SMTP timeout')))
    const id = `${Date.now()}.${process.pid}@${os.hostname()}`
    const message = [
      `From: ${from}`, `To: ${to}`, `Subject: ${subject}`,
      `Date: ${new Date().toUTCString().replace('GMT', '+0000')}`,
      `Message-ID: <${id}>`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8',
      'Auto-Submitted: auto-generated', '', body,
    ].join('\r\n').replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..')
    const steps = [
      ['220', `EHLO ${os.hostname()}`], ['250', `MAIL FROM:<${from}>`], ['250', `RCPT TO:<${to}>`],
      ['250', 'DATA'], ['354', `${message}\r\n.`], ['250', 'QUIT'], ['221', null],
    ]
    let buf = ''
    sock.on('data', chunk => {
      buf += chunk.toString('latin1')
      let m
      // A complete reply ends with a "code<space>" line
      while ((m = /^(\d{3}) .*\r?\n/m.exec(buf))) {
        buf = buf.slice(m.index + m[0].length)
        const [expect, next] = steps.shift()
        if (m[1] !== expect) return sock.destroy(new Error(`SMTP: expected ${expect}, got ${m[0].trim()}`))
        if (next === null) { sock.end(); return resolve() }
        sock.write(next + '\r\n')
      }
    })
    sock.on('error', reject)
    sock.on('close', () => reject(new Error('SMTP connection closed')))
  })
}

function alertText(report, problems) {
  const when = t => new Date(t * 1000).toISOString().replace('.000Z', 'Z')
  const lines = [
    `${report.orgName} reports mail for ${report.domain} from authorized hosts`,
    `that failed DKIM between ${when(report.begin)} and ${when(report.end)}`,
    `(report ${report.reportId}).`, '',
  ]
  for (const { record, cls } of problems) {
    lines.push(`${record.sourceIp}: ${record.count} message(s), ${cls === 'failing'
      ? 'DMARC FAILED (DKIM and SPF)' : 'DKIM failed, SPF passed'}; disposition ${record.disposition || '?'}`)
    for (const d of record.auth.dkim) lines.push(`  dkim ${d.domain} s=${d.selector}: ${d.result}`)
    for (const s of record.auth.spf) lines.push(`  spf ${s.domain} (${s.scope || 'mfrom'}): ${s.result}`)
    for (const r of record.auth.reasons) lines.push(`  reason: ${r.type} ${r.comment}`)
  }
  return lines.join('\n') + '\n'
}

// ── Ingestion ────────────────────────────────────────────────

function createIngester(store, { authorizedSources = [], alertTo = null, alertFrom = null,
                                 retentionDays = 400, send = smtpSend, log = console.log,
                                 policyLookup = lookupPolicy } = {}) {
  const isAuthorized = authorizedList(authorizedSources)

  // Live _dmarc record per domain, cached for five minutes
  const policyCache = new Map()
  async function publishedPolicy(domain) {
    const hit = policyCache.get(domain)
    if (hit && hit.until > Date.now()) return hit.policy
    const policy = await policyLookup(domain)
    policyCache.set(domain, { policy, until: Date.now() + 5 * 60 * 1000 })
    return policy
  }

  // Store every report in a message. Returns the reports added; throws only
  // when the database fails (LMTP answers that with a temporary error).
  async function ingest(raw, source = 'message') {
    const { reports, problems } = extractReports(raw)
    if (reports.length === 0) {
      log(`DMARC: ignored ${source}: no report found${problems.length ? ` (${problems.join('; ')})` : ''}`)
      return []
    }
    const added = []
    const cutoff = Math.floor(Date.now() / 1000) - retentionDays * 86400
    for (const { report, xml } of reports) {
      const desc = `${report.orgName} report ${report.reportId} for ${report.domain}`
      if (!store.hasDomain(report.domain)) {
        log(`DMARC: ignored ${desc}: not a hosted domain`)
        continue
      }
      // Storing it would only see it pruned again (and a later copy look new)
      if (report.end < cutoff) {
        log(`DMARC: ignored ${desc}: ended before the ${retentionDays}-day retention window`)
        continue
      }
      const id = store.addDmarcReport(report, zlib.gzipSync(xml))
      if (id === null) {
        log(`DMARC: ${desc} is a duplicate`)
        continue
      }
      const messages = report.records.reduce((n, r) => n + r.count, 0)
      log(`DMARC: stored ${desc} (${report.records.length} sources, ${messages} messages)`)
      added.push({ id, report })
    }
    if (added.length) store.pruneDmarc(cutoff)
    for (const { report } of added) await afterStore(report)
    return added
  }

  // Alerts and reverse DNS happen after the report is safely stored
  async function afterStore(report) {
    const problems = report.records
      .map(record => ({ record, cls: classify(record, isAuthorized) }))
      .filter(p => p.cls === 'failing' || p.cls === 'dkim-broken')
    if (problems.length) {
      const failing = problems.some(p => p.cls === 'failing')
      log(`DMARC: ALERT ${report.orgName} report ${report.reportId}: ${problems.length} authorized source(s) ` +
          `failed DKIM for ${report.domain}${failing ? ', DMARC failed' : ''}`)
      if (alertTo) {
        try {
          await send({
            from: alertFrom, to: alertTo, body: alertText(report, problems),
            subject: `DMARC ${failing ? 'FAILURE' : 'warning'}: ${report.domain} mail failing DKIM (${report.orgName})`,
          })
          log(`DMARC: alert sent to ${alertTo}`)
        } catch (err) {
          log(`DMARC: could not send alert to ${alertTo}: ${err.message}`)
        }
      }
    }
    const ips = [...new Set(report.records.map(r => r.sourceIp))].filter(ip => !store.dmarcPtr(ip))
    await Promise.all(ips.map(async ip => store.setDmarcPtr(ip, await reverse(ip))))
  }

  return { ingest, isAuthorized, authorizedSources, publishedPolicy }
}

// ── LMTP ─────────────────────────────────────────────────────
// RFC 2033, without pipelining (postfix then waits for each reply). After
// DATA there's one reply per accepted recipient.

function lmtpHandler({ accepts, deliver, maxSize = MAX_MESSAGE, log = console.log }) {
  return sock => {
    let buf = Buffer.alloc(0)
    let busy = false
    let txn = null
    let data = null           // { chunks, size, tooBig } while reading DATA
    const reset = () => { txn = { from: null, rcpts: [] }; data = null }
    const reply = s => sock.write(s.replace(/\n/g, '\r\n') + '\r\n')
    reset()
    sock.setTimeout(5 * 60 * 1000, () => sock.destroy())
    sock.on('error', () => {})
    reply(`220 ${os.hostname()} couchmail LMTP`)

    async function endData() {
      const { chunks, tooBig } = data
      const rcpts = txn.rcpts
      let status
      if (tooBig) {
        status = '552 5.3.4 Message too big'
      } else {
        try {
          await deliver(Buffer.concat(chunks))
          status = '250 2.0.0 OK'
        } catch (err) {
          log(`DMARC: delivery failed, deferring: ${err.stack || err.message}`)
          status = '451 4.3.0 Temporary failure'
        }
      }
      for (const _ of rcpts) reply(status)
      reset()
    }

    function command(line) {
      const [verb] = line.split(' ', 1)
      const arg = line.slice(verb.length).trim()
      switch (verb.toUpperCase()) {
        case 'LHLO':
          return reply(`250-${os.hostname()}\n250-8BITMIME\n250-ENHANCEDSTATUSCODES\n250 SIZE ${maxSize}`)
        case 'MAIL': {
          const m = /^FROM:\s*<([^>]*)>(.*)$/i.exec(arg)
          if (!m) return reply('501 5.5.4 Syntax: MAIL FROM:<address>')
          const size = /\bSIZE=(\d+)/i.exec(m[2])
          if (size && parseInt(size[1], 10) > maxSize) return reply('552 5.3.4 Message too big')
          reset()
          txn.from = m[1]
          return reply('250 2.1.0 OK')
        }
        case 'RCPT': {
          if (txn.from === null) return reply('503 5.5.1 MAIL first')
          const m = /^TO:\s*<([^>]*)>/i.exec(arg)
          if (!m) return reply('501 5.5.4 Syntax: RCPT TO:<address>')
          if (!accepts(norm(m[1]))) return reply('550 5.1.1 No such recipient here')
          txn.rcpts.push(norm(m[1]))
          return reply('250 2.1.5 OK')
        }
        case 'DATA':
          if (txn.rcpts.length === 0) return reply('503 5.5.1 RCPT first')
          data = { chunks: [], size: 0, tooBig: false }
          return reply('354 End data with <CR><LF>.<CR><LF>')
        case 'RSET': reset(); return reply('250 2.0.0 OK')
        case 'NOOP': return reply('250 2.0.0 OK')
        case 'VRFY': return reply('252 2.5.0 Cannot verify')
        case 'QUIT': reply('221 2.0.0 Bye'); return sock.end()
        default: return reply('500 5.5.2 Unknown command')
      }
    }

    async function pump() {
      if (busy) return
      busy = true
      try {
        let nl
        while ((nl = buf.indexOf(0x0a)) >= 0) {
          const line = buf.subarray(0, nl + 1)
          buf = buf.subarray(nl + 1)
          if (data) {
            const content = line.subarray(0, line.length - (line[line.length - 2] === 0x0d ? 2 : 1))
            if (content.length === 1 && content[0] === 0x2e) {
              await endData()
              continue
            }
            const unstuffed = line[0] === 0x2e ? line.subarray(1) : line
            data.size += unstuffed.length
            if (data.size > maxSize) { data.tooBig = true; data.chunks = [] }
            if (!data.tooBig) data.chunks.push(Buffer.from(unstuffed))
          } else {
            command(line.toString('latin1').replace(/\r?\n$/, ''))
          }
        }
        // A line that never ends: drop it (and the message, if in DATA)
        if (buf.length > (data ? maxSize : 4096)) {
          if (data) { data.tooBig = true; data.chunks = []; buf = Buffer.alloc(0) }
          else { reply('500 5.5.2 Line too long'); sock.destroy() }
        }
      } finally {
        busy = false
      }
      if (buf.indexOf(0x0a) >= 0) pump()
    }

    sock.on('data', chunk => { buf = Buffer.concat([buf, chunk]); pump() })
  }
}

// Settings from the environment (set by the NixOS module). Reporting is on
// when at least one report address is configured.
function configFromEnv(env) {
  const list = v => String(v || '').split(/[\s,]+/).filter(Boolean)
  const addresses = list(env.DMARC_ADDRESSES).map(norm)
  return {
    enabled: addresses.length > 0,
    addresses,
    port: parseInt(env.DMARC_PORT || '40577', 10),
    authorizedSources: list(env.DMARC_AUTHORIZED_SOURCES),
    alertTo: env.DMARC_ALERT_TO || null,
    alertFrom: env.DMARC_ALERT_FROM || addresses[0] || null,
    retentionDays: parseInt(env.DMARC_RETENTION_DAYS || '400', 10),
  }
}

module.exports = {
  NotAReport, CLASSES, MAX_MESSAGE, configFromEnv,
  parseReport, extractReports, unpack, classify, authorizedList, parseDmarcRecord,
  createIngester, lmtpHandler, smtpSend,
}
