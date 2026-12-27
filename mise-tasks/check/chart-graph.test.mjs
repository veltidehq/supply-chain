// Story 6.1 chart render tests: the interval of the graph check (AC 4) and the operator commands in the README (AC 3).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { CHART, REPO, controlPlane, environment, render, supplyChainContainer } from './chart-render.mjs';

const interval = (...args) => {
	const { docs } = render(...args);
	return environment(docs, supplyChainContainer(controlPlane(docs))).get('SUPPLY_CHAIN_GRAPH_CHECK_INTERVAL');
};

test('the graph check runs each day unless the value sets another interval', () => {
	assert.equal(interval(), '24h');
	assert.equal(interval('--set', 'control-plane.graph.checkInterval=6h'), '6h');
	// 0 reaches the binary, which refuses it at start instead of taking the default.
	assert.equal(interval('--set', 'control-plane.graph.checkInterval=0'), '0');
});

test('the README documents the interval and both commands', () => {
	const text = readFileSync(join(REPO, CHART, 'README.md'), 'utf8');
	for (const words of ['| `control-plane.graph.checkInterval` |', 'supply-chain graph check', 'supply-chain graph rebuild']) assert.ok(text.includes(words), `README names ${words}`);
});
