import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..');

const HTML_FILES = [
  {
    name: 'android placeholder-card.html',
    filePath: path.join(repoRoot, 'apps/android/app/src/main/assets/placeholder-card.html'),
  },
  {
    name: 'ios placeholder-card.html',
    filePath: path.join(repoRoot, 'apps/ios/Sentinel/Resources/placeholder-card.html'),
  },
];

function loadCardHelpers(filePath) {
  const html = fs.readFileSync(filePath, 'utf8');
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.ok(scriptMatches.length > 0, `Expected <script> block in ${filePath}`);
  const script = scriptMatches[scriptMatches.length - 1][1];

  const escapeStart = script.indexOf('function escapeHtml(');
  const escapeEnd = script.indexOf('function ', escapeStart + 1);
  assert.ok(escapeStart !== -1 && escapeEnd !== -1, 'Could not locate escapeHtml');
  const escapeHtmlSrc = script.slice(escapeStart, escapeEnd);

  const ghStart = script.indexOf('const GH_HTTP_METHOD_RE =');
  const ghEnd = script.indexOf('function swipeDirectionMap()', ghStart);
  assert.ok(ghStart !== -1 && ghEnd !== -1, 'Could not locate GitHub linkify helpers');
  const ghHelpersSrc = script.slice(ghStart, ghEnd);

  const sandbox = {};
  vm.createContext(sandbox);
  vm.runInContext(
    `${escapeHtmlSrc}\n${ghHelpersSrc}\nthis.__exports = { escapeHtml, isAllowedGitHubWebUrl, parseGitHubTargetLink, linkifyGitHubRef };`,
    sandbox
  );
  return sandbox.__exports;
}

for (const { name, filePath } of HTML_FILES) {
  const { isAllowedGitHubWebUrl, parseGitHubTargetLink, linkifyGitHubRef } = loadCardHelpers(filePath);

  test(`[${name}] linkifyGitHubRef links full PR/issue phrases cleanly`, () => {
    const prTarget = parseGitHubTargetLink('PUT /repos/openabdev/openab-sentinel/pulls/461/merge');
    assert.deepEqual({ ...prTarget }, {
      owner: 'openabdev',
      repo: 'openab-sentinel',
      kind: 'pull',
      number: '461',
      url: 'https://github.com/openabdev/openab-sentinel/pull/461',
    });

    assert.equal(
      linkifyGitHubRef('合併 PR #461', prTarget),
      '合併 <a class="sg-gh-link" href="https://github.com/openabdev/openab-sentinel/pull/461" rel="noopener noreferrer">PR #461</a>'
    );
    assert.equal(
      linkifyGitHubRef('Merge pull request #461', prTarget),
      'Merge <a class="sg-gh-link" href="https://github.com/openabdev/openab-sentinel/pull/461" rel="noopener noreferrer">pull request #461</a>'
    );
    assert.equal(
      linkifyGitHubRef('Review openabdev/openab-sentinel#461 before merge', prTarget),
      'Review <a class="sg-gh-link" href="https://github.com/openabdev/openab-sentinel/pull/461" rel="noopener noreferrer">openabdev/openab-sentinel#461</a> before merge'
    );
    assert.equal(
      linkifyGitHubRef('Merge #461', prTarget),
      'Merge <a class="sg-gh-link" href="https://github.com/openabdev/openab-sentinel/pull/461" rel="noopener noreferrer">#461</a>'
    );

    const issueTarget = parseGitHubTargetLink('POST /repos/openabdev/openab-sentinel/issues/1875/labels');
    assert.equal(issueTarget?.url, 'https://github.com/openabdev/openab-sentinel/issues/1875');
    assert.equal(
      linkifyGitHubRef('改 issue #1875 label staging', issueTarget),
      '改 <a class="sg-gh-link" href="https://github.com/openabdev/openab-sentinel/issues/1875" rel="noopener noreferrer">issue #1875</a> label staging'
    );
    assert.equal(
      linkifyGitHubRef('刪 issue #1875 reaction #999', issueTarget),
      '刪 <a class="sg-gh-link" href="https://github.com/openabdev/openab-sentinel/issues/1875" rel="noopener noreferrer">issue #1875</a> reaction #999'
    );
  });

  test(`[${name}] linkifyGitHubRef rejects malformed / partial / non-target references`, () => {
    const prTarget = parseGitHubTargetLink('PUT /repos/openabdev/openab-sentinel/pulls/461/merge');
    const issueTarget = parseGitHubTargetLink('POST /repos/openabdev/openab-sentinel/issues/1875/labels');

    const prNonMatches = [
      'PRs#461',
      '##461',
      'PR #4610',
      'xopenabdev/openab-sentinel#461',
      'issue#461',
      'PR#461',
      'reaction #999',
    ];
    for (const text of prNonMatches) {
      const rendered = linkifyGitHubRef(text, prTarget);
      assert.equal(rendered, text, `Expected no link for "${text}", got: ${rendered}`);
      assert.ok(!rendered.includes('<a '), `Must not contain <a> for "${text}"`);
    }

    const issueNonMatches = ['issues#1875', 'issue#1875', '##1875', 'issue #18750', 'reaction #999'];
    for (const text of issueNonMatches) {
      const rendered = linkifyGitHubRef(text, issueTarget);
      assert.equal(rendered, text, `Expected no link for "${text}", got: ${rendered}`);
      assert.ok(!rendered.includes('<a '), `Must not contain <a> for "${text}"`);
    }
  });

  test(`[${name}] linkifyGitHubRef preserves HTML escaping and rejects hostile URLs`, () => {
    const prTarget = parseGitHubTargetLink('PUT /repos/openabdev/openab-sentinel/pulls/461/merge');
    assert.equal(
      linkifyGitHubRef('<script>alert(1)</script> PR #461', prTarget),
      '&lt;script&gt;alert(1)&lt;/script&gt; <a class="sg-gh-link" href="https://github.com/openabdev/openab-sentinel/pull/461" rel="noopener noreferrer">PR #461</a>'
    );

    assert.equal(parseGitHubTargetLink('POST /graphql'), null);
    assert.equal(parseGitHubTargetLink('PUT /repos/../evil/pulls/461/merge'), null);
    assert.equal(isAllowedGitHubWebUrl('javascript:alert(1)'), false);
    assert.equal(isAllowedGitHubWebUrl('http://github.com/openabdev/openab-sentinel/pull/461'), false);
    assert.equal(
      linkifyGitHubRef('PR #461', { owner: 'o', repo: 'r', kind: 'pull', number: '461', url: 'javascript:alert(1)' }),
      'PR #461'
    );
  });
}
