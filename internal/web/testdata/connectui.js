// Drives the pages of TestConnectInBrowser like a person: it fills the real
// forms and presses the real buttons. Served by the test server only.
const step = (Name, OK, Info = '') => fetch('/drive/step', { method: 'POST', body: JSON.stringify({ Name, OK: !!OK, Info: String(Info) }) });
const $ = (q) => document.querySelector(q);
const press = (b) => { b.disabled = false; b.click(); };
window.confirm = () => true;
window.addEventListener('securitypolicyviolation', (e) => step('no CSP violation', false, e.violatedDirective + ' ' + e.blockedURI));

const d = await (await fetch('/drive.json')).json();
const at = location.pathname;
if (at === '/login') {
  await step('signed out: the sign-in page keeps the page', /next=%2F(connect|settings)/.test(location.search), location.search);
  $('input[name=username]').value = 'admin';
  $('input[name=password]').value = d.pw;
  press($('form[action="/login"] button, form button.primary'));
} else if (at === '/login/2fa') {
  $('input[name=code]').value = await (await fetch('/drive/code')).text();
  press($('form[action="/login/2fa"] button, form button.primary'));
} else if (at === '/connect') {
  const addr = $('input[name=addr]');
  if (d.round === 1) {
    await step('first time: the address must be typed', addr && !$('.connect-host'));
    await step('actions ticked, network actions not', $('input[name=actions]').checked && !$('input[name=ops]').checked);
    addr.value = d.fullzit;
    $('input[name=ops]').click();
  } else {
    await step('signed in: straight to the page, address known', !addr && $('.connect-host').textContent.trim() === d.fullzit);
    await step('network actions off again, with a warning', !$('input[name=ops]').checked && $('fieldset .flash.warn'));
  }
  const allow = $('button[value=allow]').getBoundingClientRect();
  await step('the page fits', document.documentElement.scrollWidth <= innerWidth + 1 && allow.width > 40 && allow.height > 20, document.documentElement.scrollWidth + ' ' + innerWidth);
  $('input[name=confirm]').value = await (await fetch('/drive/code')).text();
  press($('button[value=allow]'));
} else if (at === '/settings/fullzit') {
  const c = $('.connection');
  if (c) {
    await step('the list shows the connection', c.textContent.includes(d.fullzit));
    press(c.querySelector('form button'));
  } else {
    await step('ended on the console', $('.flash.ok'));
    await fetch('/drive/done');
  }
} else {
  await step('unexpected page', false, at);
  await fetch('/drive/done');
}
