import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { Findings } from './EmailOsintPanel';
import { emailInvestigationReport } from '../../server/emailOsint/mouth';

test('partial report renders provider failures, uncertainty and escaped target labels', () => {
  const createdAt = '2026-01-01T00:00:00Z';
  const report = emailInvestigationReport({id:'a',email:'<example>@example.com',createdAt,label:''},{
    targetId:'a',id:'b',createdAt,evidence:{
      domain:'example.com',mx:{status:'unavailable'},spf:{status:'not_found'},dkim:[],
      dmarc:{status:'invalid'},breaches:{status:'not_configured'},profile:{status:'not_requested'},
      reputation:{status:'not_requested'},
    },
  });
  const html=renderToStaticMarkup(<Findings report={report}/>);
  assert.match(html,/Partial results/);
  assert.match(html,/Provider not configured/);
  assert.match(html,/No selectors supplied/);
  assert.match(html,/&lt;example&gt;/);
  assert.match(html,/may be forged/);
});

import { Consent } from './EmailOsintPanel';

test('consent distinguishes direct email, range and password disclosures and starts unchecked', () => {
  const account = renderToStaticMarkup(<Consent />);
  const password = renderToStaticMarkup(<Consent password />);
  for (const html of [account,password]) {
    assert.match(html,/required/);
    assert.doesNotMatch(html,/checked/);
  }
  assert.match(account,/full email address; range sends six SHA-1 characters/);
  assert.match(account,/Headers stay local/);
  assert.match(password,/five SHA-1 characters/);
});

import { importTarget } from './EmailOsintPanel';

test('report import ignores evidence and refuses malformed or oversized files',async()=>{
  const target = {email:'domain:example.com',label:'Sample',id:'discard'};
  const file = (body:string) => new File([body],'report.json');
  assert.deepEqual(await importTarget(file(JSON.stringify({target,evidence:{secret:'ignored'}}))),
    {kind:'domain',email:'example.com',label:'Sample'});
  await assert.rejects(importTarget(file('[')),/Invalid report JSON/);
  await assert.rejects(importTarget(file(' '.repeat(128001))),/128 KB/);
});

import { clearChangedConsent } from './EmailOsintPanel';

test('changing lookup mode or input requires fresh consent', () => {
  const consent = { checked: true };
  const change = (target: object) => clearChangedConsent({
    currentTarget: { elements: { namedItem: () => consent } }, target,
  } as unknown as React.FormEvent<HTMLFormElement>);
  change(consent);
  assert.equal(consent.checked, true);
  change({ name: 'breachMode', value: 'direct' });
  assert.equal(consent.checked, false);
  consent.checked = true;
  change({ name: 'password' });
  assert.equal(consent.checked, false);
});
