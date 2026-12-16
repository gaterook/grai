'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {test} = require('node:test');
const {analyze} = require('./analyzer.cjs');

function graph(sources, configs) {
    const files = Object.entries(sources).map(([path, text]) => ({path, text, test: false}));
    const result = analyze({files, configs});
    const symbols = new Map(result.symbols.map(s => [s.id, s]));
    assert.equal(symbols.size, result.symbols.length);
    for (const item of [...result.symbols, ...result.sites]) {
        const file = item.file || symbols.get(item.owner).file;
        const bytes = Buffer.from(sources[file]);
        assert.ok(item.startByte < item.endByte && item.endByte <= bytes.length);
        assert.equal(item.startLine || item.line, bytes.subarray(0, item.startByte).toString().split('\n').length);
        if (item.identifier) {
            const [start, end] = item.identifier;
            assert.ok(item.startByte <= start && end <= item.endByte);
            assert.equal(bytes.subarray(start, end).toString(), item.name);
        }
    }
    for (const site of result.sites) {
        if (site.target) assert.ok(symbols.has(site.target));
        for (const id of site.candidates) assert.ok(symbols.has(id));
    }
    return {
        ...result,
        edges: result.sites.map(s => [symbols.get(s.owner).name, s.op, symbols.get(s.target)?.name]),
        names: result.symbols.map(s => s.name),
    };
}

test('uses only supplied paths, including tsconfig inheritance, re-exports, computed imports and TSX', () => {
    // Guard the worker itself. Imported code and tsconfig plugins are never loaded by Node.
    const read = fs.readFileSync;
    const lib = path.dirname(require.resolve('typescript'));
    fs.readFileSync = (file, ...args) => {
        assert.equal(path.dirname(file), lib);
        assert.match(path.basename(file), /^lib\.[a-z.0-9-]+\.d\.ts$/);
        return read(file, ...args);
    };
    try {
        const out = graph({
            'src/lib/amount.mts': '/* 💶 */ export function coût(n: number) { return n + 1; }',
            'src/lib/index.cts': 'export {coût as gross} from "./amount.mjs";',
            'src/page.tsx': `import {gross} from "@shop/index.cjs";
                const total = gross;
                export const Checkout = () => <span>{total(3)}</span>;
                export const Page = () => <Checkout />;
                export const lazy = async () => (await import("./lib/amount.mjs")).coût(4);`,
            'src/unsafe.ts': `/// <reference path="../../not-in-the-scan.d.ts" />
                import {absent} from "/outside";
                throw new Error("never execute me");`,
        }, {
            'tsconfig.json': '{"extends":"./tsconfig.base.json"}',
            'tsconfig.base.json': '{"compilerOptions":{"baseUrl":".","paths":{"@shop/*":["src/lib/*"]},"plugins":[{"name":"/outside"}]}}',
        });
        assert.ok(out.names.includes('coût'));
        assert.ok(out.symbols.find(s => s.name === 'coût').identifier);
        assert.ok(out.sites.find(s => s.name === 'coût' && s.op === 'CALL').identifier);
        assert.ok(out.edges.some(([from, op, to]) => from === 'Page' && op === 'CALL' && to === 'Checkout'));
        assert.deepEqual(out.edges.filter(([, op, to]) => op === 'CALL' && to === 'coût')
            .map(([from]) => from), ['Checkout', 'lazy']);
        assert.ok(out.edges.some(([from, op, to]) =>
            from === '<module>page' && op === 'USES_TYPE' && to === '<module>index'));
        assert.doesNotMatch(JSON.stringify(out), /never execute me|outside/);
    } finally {
        fs.readFileSync = read;
    }
});

test('distinguishes overrides, union alternatives, fields, overload bodies and implicit constructors', () => {
    const out = graph({
        'models.ts': `
            interface Ledger { post(n: number): void }
            class Local implements Ledger { total = 0; post(n: number) { this.total += n; } }
            class Remote extends Local { override post(n: number) { super.post(n); } }
            function update(rows: Ledger[]) { rows.forEach(row => row.post(2)); }
            function both(row: Local | Remote) { row.post(1); }
            function value(n: string): number;
            function value(n: number): number;
            function value(n: number | string) { return Number(n); }
            const use = () => value("5");
            const create = () => new Local();
            const ref = update;
        `,
    });
    const kinds = out.relations.map(r => r.kind);
    assert.deepEqual(kinds.sort(), ['EXTENDS', 'IMPLEMENTS', 'OVERRIDES', 'OVERRIDES']);
    for (const op of ['READ', 'WRITE']) {
        assert.ok(out.edges.some(([from, edge, to]) => from === 'post' && edge === op && to === 'total'));
    }
    const calls = out.sites.filter(s => s.name === 'post' && s.op === 'CALL');
    assert.ok(calls.some(s => s.dispatch === 'interface' && s.resolution === 'resolved'));
    assert.ok(calls.some(s => s.resolution === 'ambiguous' && !s.target && s.candidates.length === 2));
    assert.ok(out.edges.some(([from, op, to]) => from === 'create' && op === 'CONSTRUCT' && to === 'Local'));
    const value = out.sites.find(s => s.name === 'value' && s.op === 'CALL');
    assert.match(out.symbols.find(s => s.id === value.target).signature, /value\(number\|string\)/);
});

test('marks Jest, Vitest and Playwright cases without promoting arbitrary test() methods', () => {
    const out = graph({
        'src/hello.ts': 'export function hello() { return 1; }',
        'jest.ts': 'import {hello} from "./src/hello"; describe("x",()=> { it.only("case", () => hello()); });',
        'vitest.ts': 'import {it as check} from "vitest"; import {hello} from "./src/hello"; check("ok", () => hello());',
        'playwright.ts': 'import { test } from "@playwright/test"; import {hello} from "./src/hello"; test("ok", async () => hello());',
        'ordinary.ts': 'export const check = (s: string) => /x/.test(s);',
    });
    const targets = out.symbols.filter(s => s.name === 'hello');
    const tests = out.sites.filter(s => s.target === targets[0].id && s.op === 'CALL')
        .map(s => out.symbols.find(t => t.id === s.owner));
    assert.equal(tests.length, 3);
    assert.ok(tests.every(t => t.test && t.entry));
    assert.ok(!out.symbols.some(s => s.file === 'ordinary.ts' && s.test));
});

test('keeps calls to local imports named test out of the test catalog', () => {
    const out = graph({
        'src/rules.ts': 'export function test(s: string) { return !!s; } export const it = (s: string) => s;',
        'src/main.ts': `import {test, it as check} from "./rules";
            export function run() { return test("hello") && check("value"); }`,
    });
    assert.ok(!out.symbols.some(s => s.test));
    assert.deepEqual(out.edges.filter(([, op]) => op === 'CALL'),
        [['run', 'CALL', 'test'], ['run', 'CALL', 'it']]);
});

test('applies companion config aliases only to matching files without filtering the scan', () => {
    const config = (dir, scope) => JSON.stringify({
        compilerOptions: {baseUrl: '.', paths: {'@fee/*': [dir + '/*']}}, ...scope,
    });
    const use = 'import {price} from "@fee/price"; export const amount = () => price();';
    const out = graph({
        'tests/x.test.ts': use,
        'ui/cart.ts': use,
        'ui/old/cart.ts': use,
        'ui/old/cart.spec.ts': use,
        'extra.ts': 'export const visible = 1;',
        'ui/price.ts': 'export const price = () => 0;',
        'src/price.ts': 'export const price = () => 1;',
        'mock/price.ts': 'export const price = () => 2;',
    }, {
        'tsconfig.json': config('src', {include: ['tests/**/*', 'src/**/*']}),
        'tsconfig.base.json': JSON.stringify({include: ['ui/**/*'], exclude: ['ui/old']}),
        'tsconfig.app.json': config('ui', {extends: './tsconfig.base.json'}),
        'tsconfig.spec.json': config('mock', {files: ['ui/old/cart.spec.ts']}),
    });
    assert.ok(out.names.includes('visible'));
    const file = id => out.symbols.find(s => s.id === id).file;
    for (const op of ['USES_TYPE', 'CALL']) {
        assert.deepEqual(out.sites.filter(s => s.op === op).map(s => [file(s.owner), file(s.target)]), [
            ['tests/x.test.ts', 'src/price.ts'],
            ['ui/cart.ts', 'ui/price.ts'],
            ['ui/old/cart.ts', 'src/price.ts'],
            ['ui/old/cart.spec.ts', 'mock/price.ts'],
        ]);
    }
});

test('preserves a partial graph for broken files and unresolved namespace calls', () => {
    const out = graph({
        'src/bad.ts': 'import * as all from "./other"; all(); class Broken { go( {',
        'src/other.ts': 'export type Mode = "demo"; export enum Choice { A, B }',
        'src/empty.ts': '',
    }, {'tsconfig.json': '{"compilerOptions": {'});
    assert.ok(out.limitations.includes('ts_parse_errors'));
    assert.ok(out.limitations.includes('ts_config_errors'));
    assert.ok(out.names.includes('Mode') && out.names.includes('Choice'));
    assert.ok(out.sites.some(s => s.name === 'all' && s.op === 'CALL' && s.resolution === 'unresolved'));
});
