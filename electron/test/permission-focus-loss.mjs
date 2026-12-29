import assert from 'node:assert/strict';

// Called by permission-popup-layout.mjs on an isolated KWin desktop.
export async function verifyFocusLoss({
  prompt, main, native, mainNative, activate, first, second, decisions, publish,
}) {
  // Playwright ordinarily keeps the document focused even after a native
  // window switch. Exercise actual compositor focus and DOM blur together.
  const cdp = await prompt.context().newCDPSession(prompt);
  const switchAway = async (control, key) => {
    await cdp.send('Emulation.setFocusEmulationEnabled', { enabled: false });
    await activate(native);
    await prompt.waitForFunction(() => document.hasFocus());
    await prompt.locator(control).focus();
    await prompt.keyboard.down(key);
    await prompt.waitForTimeout(100);
    await activate(mainNative);
    await prompt.waitForFunction(() => !document.hasFocus());
  };
  const replace = async (event) => {
    publish([event]);
    await prompt.waitForURL(url => url.searchParams.get('request') === event.id);
    await prompt.waitForFunction(() => document.querySelector('#allowForAWhile')?.disabled === false);
    assert(await mainNative.evaluate(w => w.isFocused()), 'replacement must not take focus');
    assert.equal(decisions.length, 0);
  };

  // The key-up reaches only the other window. Waiting for it in the old
  // popup used to leave a resolved request on screen indefinitely.
  await switchAway('#allowForAWhile', 'Space');
  await main.keyboard.up('Space');
  await replace(second);
  await activate(native);
  await prompt.locator('#allowForAWhile').focus();
  await prompt.keyboard.up('Space');
  assert.equal(decisions.length, 0);

  // Keep Enter down while the card changes, then repeat it over an action.
  // Playwright marks a second down without a release as auto-repeat.
  await switchAway('#detailsToggle', 'Enter');
  await replace({ ...first, id: 'later-request' });
  await activate(native);
  await prompt.locator('#blockForAWhile').focus();
  await prompt.keyboard.down('Enter');
  await prompt.keyboard.up('Enter');
  await prompt.waitForTimeout(250);
  assert.equal(decisions.length, 0);
  assert.equal(new URL(prompt.url()).searchParams.get('request'), 'later-request');
  console.log('PASS KWin focus loss, external resolution, orphan Space release and repeated Enter');
}
