// Unit tests for DMARC report handling: node --test
const test = require('node:test')
const assert = require('node:assert/strict')
const net = require('net')
const zlib = require('zlib')
const store = require('./store')
const dmarc = require('./dmarc')

const LIVER4 = '66.228.49.9'
const LIVER6 = '2600:3c00::f03c:91ff:fe69:350'

function reportXml({ org = 'google.com', id = '1234567890', domain = 'example.com', records } = {}) {
  records = records || [
    { ip: LIVER4, count: 3, dkim: 'pass', spf: 'pass' },
    { ip: '203.0.113.7', count: 5, dkim: 'fail', spf: 'fail', disposition: 'quarantine' },
  ]
  return `<?xml version="1.0" encoding="UTF-8" ?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
  <!-- a comment -->
  <report_metadata>
    <org_name>${org}</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <extra_contact_info>https://support.google.com/a/answer/2466580</extra_contact_info>
    <report_id>${id}</report_id>
    <date_range><begin>1797638400</begin><end>1797724799</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>${domain}</domain><adkim>r</adkim><aspf>r</aspf><p>quarantine</p><sp>reject</sp><pct>100</pct>
  </policy_published>
  ${records.map(r => `<record>
    <row>
      <source_ip>${r.ip}</source_ip><count>${r.count}</count>
      <policy_evaluated><disposition>${r.disposition || 'none'}</disposition><dkim>${r.dkim}</dkim><spf>${r.spf}</spf></policy_evaluated>
    </row>
    <identifiers><header_from>${domain}</header_from></identifiers>
    <auth_results>
      <dkim><domain>${domain}</domain><selector>s2026</selector><result>${r.dkim}</result></dkim>
      <spf><domain>${domain}</domain><scope>mfrom</scope><result>${r.spf === 'pass' ? 'pass' : 'softfail'}</result></spf>
    </auth_results>
  </record>`).join('\n')}
</feedback>
`
}

// A deflated single-member zip, with sizes only in the central directory
// (bit 3: data descriptor), the way some reporters write them
function zip(name, data) {
  const deflated = zlib.deflateRawSync(data)
  const nameBuf = Buffer.from(name)
  const local = Buffer.alloc(30)
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(8, 6)
  local.writeUInt16LE(8, 8); local.writeUInt16LE(nameBuf.length, 26)
  const descriptor = Buffer.alloc(16)
  descriptor.writeUInt32LE(0x08074b50, 0); descriptor.writeUInt32LE(deflated.length, 8)
  descriptor.writeUInt32LE(data.length, 12)
  const central = Buffer.alloc(46)
  central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6)
  central.writeUInt16LE(8, 8); central.writeUInt16LE(8, 10); central.writeUInt32LE(deflated.length, 20)
  central.writeUInt32LE(data.length, 24); central.writeUInt16LE(nameBuf.length, 28); central.writeUInt32LE(0, 42)
  const cdOffset = local.length + nameBuf.length + deflated.length + descriptor.length
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(1, 8); eocd.writeUInt16LE(1, 10)
  eocd.writeUInt32LE(central.length + nameBuf.length, 12); eocd.writeUInt32LE(cdOffset, 16)
  return Buffer.concat([local, nameBuf, deflated, descriptor, central, nameBuf, eocd])
}

function message(attachment, { type = 'application/gzip', name = 'report.xml.gz' } = {}) {
  const b64 = attachment.toString('base64').replace(/.{76}/g, '$&\r\n')
  return Buffer.from([
    'Return-Path: <noreply-dmarc-support@google.com>',
    'From: noreply-dmarc-support@google.com',
    'To: dmarc@example.com',
    'Subject: Report domain: example.com Submitter: google.com',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed;',
    '\tboundary="==b0undary=="',
    '',
    '--==b0undary==',
    'Content-Type: text/plain; charset=UTF-8',
    '',
    'This is an aggregate report from google.com.',
    '--==b0undary==',
    `Content-Type: ${type}; name="${name}"`,
    'Content-Transfer-Encoding: base64',
    `Content-Disposition: attachment; filename="${name}"`,
    '',
    b64,
    '--==b0undary==--',
    '',
  ].join('\r\n'), 'latin1')
}

function memoryStore() {
  const db = store.open(':memory:')
  db.createDomain('example.com')
  return db
}

test('parses a report and its records', () => {
  const r = dmarc.parseReport(Buffer.from(reportXml()))
  assert.equal(r.orgName, 'google.com')
  assert.equal(r.reportId, '1234567890')
  assert.equal(r.domain, 'example.com')
  assert.deepEqual([r.begin, r.end], [1797638400, 1797724799])
  assert.equal(r.policy.p, 'quarantine')
  assert.equal(r.records.length, 2)
  assert.deepEqual(r.records[1].auth.dkim, [{ domain: 'example.com', selector: 's2026', result: 'fail' }])
  assert.equal(r.records[1].disposition, 'quarantine')
})

test('finds gzip, zip and plain XML reports in messages', () => {
  const xml = Buffer.from(reportXml())
  for (const [att, opts] of [
    [zlib.gzipSync(xml), {}],
    [zip('google.com!example.com!1797638400!1797724799.xml', xml), { type: 'application/zip', name: 'r.zip' }],
    [xml, { type: 'text/xml', name: 'r.xml' }],
  ]) {
    const { reports } = dmarc.extractReports(message(att, opts))
    assert.equal(reports.length, 1)
    assert.equal(reports[0].report.records.length, 2)
  }
  // ...in a message stored gzipped, as dovecot's mail_compress leaves them
  assert.equal(dmarc.extractReports(zlib.gzipSync(message(zlib.gzipSync(xml)))).reports.length, 1)
  // ...and bare report files
  assert.equal(dmarc.extractReports(zlib.gzipSync(xml)).reports.length, 1)
  assert.equal(dmarc.extractReports(xml).reports.length, 1)
})

test('refuses DOCTYPEs, bombs and junk without throwing', () => {
  const evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><feedback>&a;</feedback>'
  let out = dmarc.extractReports(Buffer.from(evil))
  assert.equal(out.reports.length, 0)
  assert.match(out.problems.join(), /DOCTYPE/)

  const bomb = zlib.gzipSync(Buffer.alloc(64 * 1024 * 1024, 0x20))
  out = dmarc.extractReports(message(bomb))
  assert.equal(out.reports.length, 0)

  out = dmarc.extractReports(Buffer.from('Subject: hi\r\n\r\nbuy now\r\n'))
  assert.equal(out.reports.length, 0)
  out = dmarc.extractReports(message(zlib.gzipSync(Buffer.from('<feedback><report_metadata>'))))
  assert.equal(out.reports.length, 0)
})

test('classifies against authorized sources', () => {
  const auth = dmarc.authorizedList([LIVER4, '2600:3c00::/64'])
  const c = (ip, dkim, spf) => dmarc.classify({ sourceIp: ip, dkim, spf }, auth)
  assert.equal(c(LIVER4, 'pass', 'pass'), 'ok')
  assert.equal(c(LIVER6, 'fail', 'pass'), 'dkim-broken')
  assert.equal(c(LIVER6, 'fail', 'fail'), 'failing')
  assert.equal(c('203.0.113.7', 'fail', 'fail'), 'spoofed')
  assert.equal(c('203.0.113.7', 'pass', 'fail'), 'other-pass')
})

test('parses published DMARC records and caches lookups', async () => {
  assert.deepEqual(dmarc.parseDmarcRecord('v=DMARC1; p=quarantine; sp=reject; rua=mailto:dmarc@example.com'),
    { p: 'quarantine', sp: 'reject', np: null, pct: null })
  assert.deepEqual(dmarc.parseDmarcRecord('v=DMARC1;p=reject;pct=50'), { p: 'reject', sp: null, np: null, pct: '50' })
  assert.equal(dmarc.parseDmarcRecord('v=spf1 mx ~all'), null)

  let calls = 0
  const ing = dmarc.createIngester(memoryStore(), {
    policyLookup: async d => (calls++, d === 'example.com' ? { p: 'quarantine' } : null),
  })
  assert.deepEqual(await ing.publishedPolicy('example.com'), { p: 'quarantine' })
  assert.deepEqual(await ing.publishedPolicy('example.com'), { p: 'quarantine' })
  assert.equal(await ing.publishedPolicy('other.test'), null)
  assert.equal(calls, 2)
})

test('migrates a version 1 database', () => {
  const { DatabaseSync } = require('node:sqlite')
  const path = require('path').join(require('os').tmpdir(), `couchmail-test-${process.pid}.db`)
  const fs = require('fs')
  try {
    store.open(path)
    const raw = new DatabaseSync(path)
    raw.exec('DROP TABLE dmarc_records; DROP TABLE dmarc_reports; DROP TABLE dmarc_ptr; PRAGMA user_version = 1')
    raw.close()
    const db = store.open(path)
    assert.equal(db.db.prepare('PRAGMA user_version').get().user_version, 2)
    assert.deepEqual(db.listDmarcReports(null), [])
  } finally {
    for (const f of [path, path + '-wal', path + '-shm']) fs.rmSync(f, { force: true })
  }
})

test('ingest stores once, skips other domains, and alerts on our own failures', async () => {
  const db = memoryStore()
  const sent = []
  const logs = []
  const ing = dmarc.createIngester(db, {
    authorizedSources: [LIVER4, LIVER6], alertTo: 'josh@example.com', alertFrom: 'dmarc@example.com',
    send: async m => sent.push(m), log: l => logs.push(l),
  })

  assert.equal((await ing.ingest(message(zlib.gzipSync(Buffer.from(reportXml()))))).length, 1)
  assert.equal(sent.length, 0, 'spoofed mail alone is no alert')
  assert.equal((await ing.ingest(message(zlib.gzipSync(Buffer.from(reportXml()))))).length, 0)
  assert.ok(logs.some(l => /duplicate/.test(l)))

  assert.equal((await ing.ingest(Buffer.from(reportXml({ id: 'x', domain: 'other.test' })))).length, 0)
  assert.ok(logs.some(l => /not a hosted domain/.test(l)))

  const bad = reportXml({ id: 'bad', records: [{ ip: LIVER6, count: 2, dkim: 'fail', spf: 'fail' }] })
  assert.equal((await ing.ingest(Buffer.from(bad))).length, 1)
  assert.equal(sent.length, 1)
  assert.match(sent[0].subject, /FAILURE/)
  assert.match(sent[0].body, new RegExp(LIVER6.replace(/[.:]/g, '\\$&')))

  const reports = db.listDmarcReports(null)
  assert.equal(reports.length, 2)
  const detail = db.getDmarcReport(reports.find(r => r.report_id === '1234567890').id)
  assert.equal(detail.records.length, 2)
  assert.equal(detail.policy.sp, 'reject')
  const rows = db.dmarcSources(['example.com'], 0)
  assert.equal(rows.reduce((n, r) => n + r.messages, 0), 10)

  // Reports already past retention are skipped, so later copies stay duplicates
  const old = reportXml({ id: 'old' }).replace(/1797638400/, '1000').replace(/1797724799/, '2000')
  assert.equal((await ing.ingest(Buffer.from(old))).length, 0)
  assert.ok(logs.some(l => /old for example.com: ended before the 400-day retention window/.test(l)))

  assert.equal(db.pruneDmarc(Number.MAX_SAFE_INTEGER), 2)
  assert.deepEqual(db.listDmarcReports(null), [])
})

// Drives the LMTP listener with a scripted client
async function lmtpSession(handlerOpts, script) {
  const server = net.createServer(dmarc.lmtpHandler({ log: () => {}, ...handlerOpts }))
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  const sock = net.connect(server.address().port, '127.0.0.1')
  let buf = ''
  const waiters = []
  sock.on('data', d => {
    buf += d.toString('latin1')
    let i
    while ((i = buf.indexOf('\r\n')) >= 0) {
      const line = buf.slice(0, i)
      buf = buf.slice(i + 2)
      if (/^\d{3} /.test(line)) waiters.shift()(line)
    }
  })
  const next = () => new Promise(r => waiters.push(r))
  const replies = [await next()]
  for (const [send, n = 1] of script) {
    const pending = Array.from({ length: n }, next)
    sock.write(send + '\r\n')
    for (const p of pending) replies.push(await p)
  }
  sock.end()
  server.close()
  return replies
}

test('LMTP accepts only report addresses and answers per recipient', async () => {
  const delivered = []
  const xml = reportXml().replace(/\n/g, '\r\n')
  const replies = await lmtpSession({
    accepts: a => a === 'dmarc@example.com',
    deliver: async raw => delivered.push(raw),
  }, [
    ['LHLO test'],
    ['MAIL FROM:<noreply@google.com> SIZE=1000'],
    ['RCPT TO:<someone@example.com>'],
    ['RCPT TO:<DMARC@example.com>'],
    ['DATA'],
    ['Subject: r\r\n\r\n.leading dot\r\n' + xml + '.', 1],
    ['MAIL FROM:<x@y.test> SIZE=999999999'],
    ['QUIT'],
  ])
  assert.deepEqual(replies.map(r => r.slice(0, 3)), ['220', '250', '250', '550', '250', '354', '250', '552', '221'])
  assert.equal(delivered.length, 1)
  assert.match(delivered[0].toString(), /^Subject: r\r\n\r\nleading dot\r\n<\?xml/)
})

test('LMTP defers when delivery fails', async () => {
  const replies = await lmtpSession({
    accepts: () => true,
    deliver: async () => { throw new Error('database is locked') },
  }, [['LHLO t'], ['MAIL FROM:<>'], ['RCPT TO:<a@example.com>'], ['RCPT TO:<b@example.com>'], ['DATA'], ['x\r\n.', 2]])
  assert.deepEqual(replies.slice(-2).map(r => r.slice(0, 3)), ['451', '451'])
})
