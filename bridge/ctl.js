// couchmail-ctl: bootstrap and maintenance commands on the bridge's database.
// Run as the couchmail user (e.g. `sudo -u couchmail couchmail-ctl ...`).
// Passwords are read from stdin, never from argv.

const fs = require('fs')
const store = require('./store')
const { hashPassword } = require('./passwords')
const { importFromCouch, couchFromEnv } = require('./import-couch')
const path = require('path')
const dmarc = require('./dmarc')

const usage = `usage: couchmail-ctl <command> [args]

  add-domain <domain>
  add-user <address> [--admin]       password on stdin
  set-password <address>             password on stdin
  set-admin <address> <true|false>
  add-domain-admin <domain> <address>
  list                               domains, users and aliases
  import-dmarc <path|->...           store DMARC aggregate reports from messages
                                     (.eml, maildir files) or report files
                                     (.xml, .xml.gz, .zip); directories are
                                     read recursively, - reads one from stdin.
                                     Sends no alerts.
  dump                               everything as JSON (includes password hashes)
  import-couchdb [--couch-env FILE] [--into PATH]
                                     import from CouchDB without the bridge: into
                                     memory (a dry run; prints warnings and the
                                     result) or into a new database at PATH

DB_PATH selects the database (default /var/lib/couchmail/couchmail.db).
import-couchdb never opens it; it reads COUCH_PASSWORD (and optionally
COUCH_HOST, COUCH_PORT, COUCH_USER) from the environment or FILE.`

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = ''
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', chunk => data += chunk)
    process.stdin.on('end', () => resolve(data.replace(/\r?\n$/, '')))
    process.stdin.on('error', reject)
  })
}

async function readPassword() {
  if (process.stdin.isTTY) process.stderr.write('Password (then Ctrl-D): ')
  const password = await readStdin()
  if (password.length < 8) throw new store.Invalid('Password must be at least 8 characters')
  return password
}

// KEY=VALUE lines, as in a systemd EnvironmentFile
function readEnvFile(path) {
  const env = {}
  for (const line of fs.readFileSync(path, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$/)
    if (m) env[m[1]] = m[2].replace(/^(["'])(.*)\1$/, '$2')
  }
  return env
}

function option(args, name) {
  const i = args.indexOf(name)
  if (i === -1) return null
  if (i + 1 >= args.length) throw new store.Invalid(usage)
  return args[i + 1]
}

function printList(db) {
  for (const d of db.listDomains(null)) {
    console.log(`${d.name}  (${d.users} users, ${d.aliases} aliases${d.admins.length ? `, admins: ${d.admins.join(', ')}` : ''})`)
  }
  for (const u of db.listUsers(null)) {
    console.log(`user   ${u.address}${u.isAdmin ? '  [admin]' : ''}${u.hasPassword ? '' : '  [no password]'}`)
  }
  for (const a of db.listAliases(null)) console.log(`alias  ${a.address} -> ${a.target}`)
}

async function importCouchdb(args) {
  const envFile = option(args, '--couch-env')
  const into = option(args, '--into')
  let couch
  try {
    couch = couchFromEnv({ ...process.env, ...(envFile ? readEnvFile(envFile) : {}) })
  } catch (err) {
    throw new store.Invalid(err.message)
  }
  if (into && fs.existsSync(into)) throw new store.Invalid(`${into} already exists; --into creates a new database`)

  const db = store.open(into || ':memory:')
  await importFromCouch(db, couch)
  console.log()
  printList(db)
  if (!into) console.log('\nDry run: nothing was written')
}

const DB_COMMANDS = new Set(['add-domain', 'add-user', 'set-password', 'set-admin', 'add-domain-admin', 'list', 'dump',
                             'import-dmarc'])

function* walk(p) {
  if (fs.statSync(p).isDirectory()) {
    for (const name of fs.readdirSync(p).sort()) yield* walk(path.join(p, name))
  } else {
    yield p
  }
}

async function importDmarc(db, args) {
  const ingester = dmarc.createIngester(db, { alertTo: null })
  let added = 0, read = 0
  for (const arg of args) {
    const files = arg === '-' ? ['-'] : walk(arg)
    for (const file of files) {
      const raw = file === '-' ? fs.readFileSync(0) : fs.readFileSync(file)
      read++
      if (raw.length > dmarc.MAX_MESSAGE) {
        console.log(`DMARC: ignored ${file}: larger than ${dmarc.MAX_MESSAGE} bytes`)
        continue
      }
      added += (await ingester.ingest(raw, file === '-' ? 'stdin' : file)).length
    }
  }
  console.log(`Read ${read} file(s), stored ${added} new report(s)`)
}

async function main(argv) {
  const [cmd, ...args] = argv
  const need = n => { if (args.length < n) throw new store.Invalid(usage) }
  if (cmd === 'import-couchdb') return importCouchdb(args)
  // Don't create a database just to print usage
  if (!DB_COMMANDS.has(cmd)) {
    console.error(usage)
    process.exit(cmd ? 2 : 0)
  }
  const db = store.open(process.env.DB_PATH || '/var/lib/couchmail/couchmail.db')

  switch (cmd) {
    case 'add-domain':
      need(1)
      db.createDomain(args[0])
      break
    case 'add-user': {
      need(1)
      const address = store.norm(args[0])
      if (!db.hasDomain(store.domainOf(address))) {
        throw new store.Invalid(`${store.domainOf(address)} is not a mail domain; add-domain it first`)
      }
      db.createUser({ address, passwordHash: await hashPassword(await readPassword()), isAdmin: args.includes('--admin') })
      break
    }
    case 'set-password':
      need(1)
      db.setPassword(args[0], await hashPassword(await readPassword()))
      break
    case 'set-admin':
      need(2)
      if (!['true', 'false'].includes(args[1])) throw new store.Invalid(usage)
      db.setAdmin(args[0], args[1] === 'true')
      break
    case 'add-domain-admin':
      need(2)
      db.addDomainAdmin(args[0], args[1])
      break
    case 'list':
      printList(db)
      break
    case 'dump':
      console.log(JSON.stringify(db.dump(), null, 2))
      break
    case 'import-dmarc':
      need(1)
      await importDmarc(db, args)
      break
  }
}

main(process.argv.slice(2)).catch(err => {
  console.error(err instanceof store.Invalid || err instanceof store.Conflict || err instanceof store.NotFound
    || err.message.startsWith('CouchDB ') ? err.message : err.stack)
  process.exit(1)
})
