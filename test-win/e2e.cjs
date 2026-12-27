'use strict'
// Kör den byggda appen på riktig Windows med en riktig engångskod: skriver koden, startar, väntar på resultatet. Körs av GitHub Actions.
const { _electron } = require('playwright-core')
const assert = require('assert')
;(async () => {
  const app = await _electron.launch({ executablePath: process.argv[2], timeout: 60000 })
  const w = await app.firstWindow()
  await w.fill('#code', 'AAAA-AAAA')
  await w.check('#ok'); await w.check('#own'); await w.click('#go')
  await w.waitForFunction(() => document.getElementById('e1').textContent, null, { timeout: 30000 })
  console.log('fel kod ->', await w.textContent('#e1'))
  await w.fill('#code', process.env.CODE)
  await w.click('#go')
  await w.waitForSelector('#s2:not(.hide)', { timeout: 30000 })
  console.log('startad:', await w.textContent('#who'))
  const t0 = Date.now(); let worst = 0; let n = 0
  while (await w.isVisible('#s2')) {
    const a = Date.now(); await app.evaluate(() => 1); worst = Math.max(worst, Date.now() - a)
    if (n++ % 15 === 0) { console.log(Math.round((Date.now() - t0) / 1000) + ' s', await w.textContent('#phase'), await w.textContent('#nf'), 'filer', await w.textContent('#nh'), 'träffar'); await w.screenshot({ path: 'pagar.png' }) }
    if (Date.now() - t0 > 25 * 60000) throw new Error('för långsam')
    await new Promise((r) => setTimeout(r, 1000))
  }
  const text = await w.textContent('#rs'); const list = await w.innerText('#list')
  await w.screenshot({ path: 'klart.png' })
  console.log('klart efter', Math.round((Date.now() - t0) / 1000), 's. Längsta häng', worst, 'ms')
  console.log(await w.textContent('#rt'), '|', text); console.log(list.slice(0, 3000))
  assert(text.includes('Resultatet är skickat'), 'inte skickat')
  assert(list.includes('jjsploit-test.exe'), 'testfilen hittades inte')
  assert(list.includes('jjsploit-autostart'), 'autostart hittades inte')
  assert(!list.toLowerCase().includes('runneradmin'), 'användarnamnet läckte')
  await app.close()
})().catch((e) => { console.error(e); process.exit(1) })
