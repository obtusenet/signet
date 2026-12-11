// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

// screenshots.mjs: take the README's screenshots (make screenshots).
//
//   node scripts/screenshots.mjs [OUT]
//
// It starts the sample signet of examples/screenshots on a free loopback
// port, in a temporary directory, and walks its pages as a member would:
// the sign-in page, a wrong password, a mailed PIN, registration and
// recovery, then the account page while adding a picture, a passkey (a
// virtual authenticator of Chromium's) and an authenticator app, the
// second step of a sign-in, and the page a security-key invite opens.
// The PIN message is photographed too, from the stand-in sendmail.
//
// Each state is the whole page, taken light and dark, as
// <name>-light.png and <name>-dark.png in OUT, docs/screenshots by
// default; the message only light.  SHOTS_DEBUG=1 prints the page's
// console and every request but a GET, for when a step stops.  The member's
// picture is drawn here, so the repository holds no images but the
// screenshots.
//
// build/signet must be built (make screenshots does it).  Playwright is
// not a dependency of signet: set PLAYWRIGHT to its index.mjs, or have
// it where node can import it.

import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { execFileSync, spawn } from 'node:child_process'

const ROOT = path.resolve(new URL('..', import.meta.url).pathname)
const OUT = path.resolve(process.argv[2] || path.join(ROOT, 'docs', 'screenshots'))
const SIGNET = path.join(ROOT, 'build', 'signet')
const SAMPLE = path.join(ROOT, 'examples', 'screenshots', 'config.yaml')
const MEMBER = { email: 'ada@example.com', password: 'correct-horse-battery-staple' }
const VIEW = { width: 1280, height: 900 }
const SCHEMES = ['light', 'dark']

let playwright
try {
  playwright = await import(process.env.PLAYWRIGHT || 'playwright')
} catch {
  console.error('screenshots: Playwright is not installed; set PLAYWRIGHT to its index.mjs')
  process.exit(2)
}
const { chromium } = playwright.default ?? playwright
if (!fs.existsSync(SIGNET)) {
  console.error('screenshots: no build/signet; make build first')
  process.exit(2)
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'signet-shots-'))
const mailDir = path.join(work, 'mail')
const browser = await chromium.launch()
let server
let shots = 0

try {
  fs.mkdirSync(OUT, { recursive: true })
  fs.mkdirSync(mailDir)
  const origin = await startSignet()
  const picture = await drawPicture()
  const ctx = await browser.newContext({ viewport: VIEW })
  const page = await ctx.newPage()
  if (process.env.SHOTS_DEBUG) page.on('response', async (r) => { if (r.request().method() !== 'GET') console.log('   ', r.request().method(), r.url(), r.status(), (await r.text().catch(() => '')).slice(0, 200)) })
  if (process.env.SHOTS_DEBUG) page.on('console', (m) => console.log('    console:', m.text()))
  page.on('pageerror', (e) => { throw new Error(`screenshots: ${page.url()}: ${e.message}`) })

  // Signed out.
  await open(page, origin + '/login')
  await shoot(page, 'login')

  await page.fill('#email', MEMBER.email)
  await page.fill('#password', 'not-the-password')
  await page.click('#login-form button[type=submit]')
  await visible(page, '#error-message.visible')
  await shoot(page, 'login-error')

  await open(page, origin + '/login')
  await page.fill('#pin-email', MEMBER.email)
  await page.click('#send-pin-button')
  await visible(page, '#pin-step', 'visible')
  await shoot(page, 'login-pin')
  await shootMail(ctx, 'mail-pin')

  await open(page, origin + '/register')
  await shoot(page, 'register')
  await open(page, origin + '/recover')
  await shoot(page, 'recover')

  // Signed in: the account page, as the member fills it.
  await signIn(page, origin)
  await open(page, origin + '/account')
  await shoot(page, 'account-new')

  await page.click('#avatar-edit')
  await visible(page, '#avatar-section', 'visible')
  await page.setInputFiles('#avatar-file', picture)
  await visible(page, '#avatar-preview-box', 'visible')
  await page.click('#avatar-save')
  await visible(page, '#avatar-preview-box', 'hidden')

  const cdp = await ctx.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
  })
  await page.fill('#label', 'Laptop')
  await page.click('#add')
  await visible(page, '#keys li')

  await page.fill('#totp-label', 'Phone')
  await page.click('#totp-begin button[type=submit]')
  await visible(page, '#totp-finish', 'visible')
  await page.locator('#totp-qr').evaluate((img) => img.complete || new Promise((r) => (img.onload = r)))
  await shoot(page, 'account-totp')
  const secret = (await page.textContent('#totp-secret')).replace(/\s+/g, '')
  await page.fill('#totp-code', totp(secret))
  await page.click('#totp-finish button[type=submit]')
  await visible(page, '#recovery-codes', 'visible')
  await shoot(page, 'account-recovery')
  await page.click('#recovery-done')

  await open(page, origin + '/account')
  await shoot(page, 'account')

  // The second step: a password, then the authenticator app.
  await open(page, origin + '/logout')
  await open(page, origin + '/login')
  await page.fill('#email', MEMBER.email)
  await page.fill('#password', MEMBER.password)
  await page.click('#login-form button[type=submit]')
  await visible(page, '#code-form', 'visible')
  await shoot(page, 'login-code')

  // A security-key invite, as an administrator hands it out.
  const invite = execFileSync(SIGNET, ['webauthn-invite', '-config', path.join(work, 'config.yaml'), MEMBER.email], { encoding: 'utf8' })
    .match(/https?:\/\/\S+/)
  if (!invite) throw new Error('screenshots: webauthn-invite printed no link')
  await ctx.clearCookies()
  await open(page, invite[0])
  await shoot(page, 'webauthn-invite')

  await ctx.close()
  console.log(`screenshots: wrote ${shots} pictures to ${path.relative(ROOT, OUT) || OUT}`)
} finally {
  await browser.close()
  if (server) server.kill()
  fs.rmSync(work, { recursive: true, force: true })
}

// startSignet writes the sample's configuration, a stand-in sendmail
// that keeps each message, and the member's account, and starts signet.
async function startSignet() {
  const port = await freePort()
  const config = fs.readFileSync(SAMPLE, 'utf8')
    .replaceAll('@DIR@', work).replaceAll('@PORT@', String(port)).replaceAll('@ROOT@', ROOT)
  const file = path.join(work, 'config.yaml')
  fs.writeFileSync(file, config)
  fs.writeFileSync(path.join(work, 'sendmail'),
    `#!/bin/sh\ncat > "${mailDir}/$(date +%s%N).eml"\n`, { mode: 0o755 })
  execFileSync(SIGNET, ['user-add', '-config', file, '-password-stdin', MEMBER.email],
    { input: MEMBER.password + '\n', stdio: ['pipe', 'ignore', 'inherit'] })
  server = spawn(SIGNET, ['serve', '-config', file], { stdio: ['ignore', 'ignore', 'inherit'] })
  const origin = `http://localhost:${port}`
  for (let i = 0; ; i++) {
    try {
      if ((await fetch(origin + '/health')).ok) return origin
    } catch {}
    if (i > 100) throw new Error('screenshots: signet did not start')
    await new Promise((r) => setTimeout(r, 100))
  }
}

async function signIn(page, origin) {
  await open(page, origin + '/login')
  await page.fill('#email', MEMBER.email)
  await page.fill('#password', MEMBER.password)
  await Promise.all([page.waitForURL((u) => !u.pathname.endsWith('/login')), page.click('#login-form button[type=submit]')])
}

// visible waits for selector to show, and says what the page said if it
// does not.
async function visible(page, selector, state = 'visible') {
  try {
    await page.locator(selector).first().waitFor({ state, timeout: 10000 })
  } catch {
    const said = await page.locator('#error-message, #message, .error-message, .message').allTextContents().catch(() => [])
    throw new Error(`screenshots: ${page.url()}: ${selector} is not ${state}; the page says: ${said.map((t) => t.trim()).filter(Boolean).join(' | ') || 'nothing'}`)
  }
}

async function open(page, url) {
  const res = await page.goto(url, { waitUntil: 'networkidle' })
  if (!res || res.status() >= 400) throw new Error(`screenshots: ${url}: ${res && res.status()}`)
}

// shoot takes the whole page in each colour scheme of schemes.
async function shoot(page, name, schemes = SCHEMES) {
  for (const scheme of schemes) {
    await page.emulateMedia({ colorScheme: scheme })
    await page.waitForTimeout(150)
    await page.screenshot({ path: path.join(OUT, `${name}-${scheme}.png`), fullPage: true })
    shots++
  }
  await page.emulateMedia({ colorScheme: 'light' })
  console.log(`  ${name}`)
}

// shootMail photographs the newest message's HTML part, light only:
// the message has no dark styles, and a mail program decides how to
// show it in the dark.
async function shootMail(ctx, name) {
  const files = fs.readdirSync(mailDir).sort()
  if (!files.length) throw new Error('screenshots: no message was sent')
  const raw = fs.readFileSync(path.join(mailDir, files.at(-1)), 'utf8')
  const html = htmlPart(raw)
  if (!html) throw new Error('screenshots: the message has no HTML part')
  const page = await ctx.newPage()
  await page.route('**/*', (route) => route.abort())
  await page.setContent(html)
  await shoot(page, name, ['light'])
  await page.close()
}

// htmlPart answers the decoded text/html part of a MIME message.
function htmlPart(raw) {
  const boundary = raw.match(/boundary="?([^";\r\n]+)"?/)
  if (!boundary) return null
  for (const part of raw.split('--' + boundary[1])) {
    const split = part.search(/\r?\n\r?\n/)
    if (split < 0) continue
    const head = part.slice(0, split)
    if (!/content-type:\s*text\/html/i.test(head)) continue
    let body = part.slice(split).trim()
    if (/quoted-printable/i.test(head)) {
      body = Buffer.from(body.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), 'latin1').toString('utf8')
    } else if (/base64/i.test(head)) {
      body = Buffer.from(body, 'base64').toString('utf8')
    }
    return body
  }
  return null
}

// drawPicture draws the member's picture, a harbour at dusk, as a PNG.
async function drawPicture() {
  const page = await browser.newPage({ viewport: { width: 512, height: 512 } })
  await page.setContent(`<body style="margin:0"><svg xmlns="http://www.w3.org/2000/svg" width="512" height="512">
    <defs><linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2c3e70"/><stop offset="1" stop-color="#f4a261"/></linearGradient></defs>
    <rect width="512" height="512" fill="url(#sky)"/>
    <circle cx="340" cy="250" r="70" fill="#ffd6a5"/>
    <path d="M0 320 C120 290 220 330 330 305 S470 290 512 310 V512 H0Z" fill="#264653"/>
    <path d="M0 400 C140 370 260 420 380 390 S480 380 512 395 V512 H0Z" fill="#1b3a4b"/>
    <path d="M150 360 h120 l-20 30 h-80Z M205 300 v58 M205 300 l40 50 h-40Z" fill="#e9c46a" stroke="#e9c46a" stroke-width="4"/>
  </svg></body>`)
  const file = path.join(work, 'picture.png')
  await page.screenshot({ path: file })
  await page.close()
  return file
}

// totp answers the current code for a base32 secret (RFC 6238, SHA-1,
// 6 digits, 30 seconds).
function totp(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const c of secret.toUpperCase().replace(/=+$/, '')) bits += alphabet.indexOf(c).toString(2).padStart(5, '0')
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)))
  const mac = crypto.createHmac('sha1', key).update(counter).digest()
  const at = mac[19] & 0xf
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1e6).padStart(6, '0')
}

function freePort() {
  return new Promise((resolve) => {
    const s = http.createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address()
      s.close(() => resolve(port))
    })
  })
}
