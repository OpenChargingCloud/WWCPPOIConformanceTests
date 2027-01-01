/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCPPOIConformanceTests <https://github.com/OpenChargingCloud/WWCPPOIConformanceTests>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { describe, expect, it } from 'vitest';

import { History, isArray, isObject, parseJSON, selectCanonicalHead, TrustAnchor, type JSONObject } from '../../../libs/WWCP_POI.TS/src/index.ts';

import { replay, replayStep, type ReplayOptions } from './replay.ts';
import { deviates, expectRefusal, histories, historyDocument, skipReason, type AnchoredSnapshotCase, type HeadSelectionVector, type ReplayStep } from './vectors.ts';


const UNCHECKED = { unanchored: true, verifyCommit: () => undefined, verifyCheckpoint: () => undefined } as const;

type CachedOutcome = { readonly ok: true } | { readonly ok: false, readonly error: unknown };

/**
 * Pure append-only epoch-1 prefixes (`fromSnapshot`, `append`, `expectHead`) are cached as their resulting head snapshot
 * `{ commit, roamingNetwork }` and built recursively one step at a time, so every unique commit in the prefix tree is
 * verified and applied once while each test still receives a fresh, isolated `History` via `History.fromSnapshot`.
 */
const prefixSnapshots = new Map<string, JSONObject>();
const controlOutcomes = new Map<string, CachedOutcome>();

function isLinearAppendPrefix(historyId: string, steps: readonly ReplayStep[]): boolean {

    if (steps.length === 0 || steps[0]?.op !== 'fromSnapshot')
        return false;

    // A snapshot of a later epoch names it, which the cached head snapshot { commit, roamingNetwork } would leave out.
    const snapDoc    = historyDocument(historyId, steps[0].document);
    if (!isObject(snapDoc) || snapDoc['epoch'] !== undefined)
        return false;
    const snapCommit = snapDoc['commit'];
    let   prevId     = isObject(snapCommit) ? snapCommit['@id'] : undefined;
    if (typeof prevId !== 'string')
        return false;

    for (let i = 1; i < steps.length; i++) {
        const step = steps[i]!;
        if (step.op === 'expectHead')
            continue;
        if (step.op !== 'append')
            return false;

        const commitDoc = historyDocument(historyId, step.document);
        if (!isObject(commitDoc))
            return false;

        const parents = commitDoc['parentIds'];
        if (!isArray(parents) || parents.length !== 1 || parents[0] !== prevId)
            return false;

        prevId = commitDoc['@id'];
        if (typeof prevId !== 'string')
            return false;
    }

    return true;

}

function prefixSnapshotOf(historyId: string, steps: readonly ReplayStep[], options: ReplayOptions): JSONObject {

    const key = JSON.stringify([ historyId, options.requiredSignatureRoles ?? null, steps ]);
    let snapshot = prefixSnapshots.get(key);

    if (snapshot === undefined) {
        const documentOf = (step: { document?: string }) => historyDocument(historyId, step.document);
        const current    = steps.length === 1
                               ? replayStep(undefined, steps[0]!, documentOf, options)
                               : replayStep(historyFromPrefix(historyId, steps.slice(0, -1), options), steps.at(-1)!, documentOf, options);
        snapshot = { commit: current.head.commit.json, roamingNetwork: current.head.network.content };
        prefixSnapshots.set(key, snapshot);
    }

    return snapshot;

}

function historyFromPrefix(historyId: string, steps: readonly ReplayStep[], options: ReplayOptions): History {

    const documentOf = (step: { document?: string }) => historyDocument(historyId, step.document);

    if (!isLinearAppendPrefix(historyId, steps))
        return replay(steps, documentOf, options)!;

    const snapshot = prefixSnapshotOf(historyId, steps, options);
    return History.fromSnapshot(snapshot, { ...UNCHECKED, ...(options.requiredSignatureRoles === undefined ? {} : { requiredSignatureRoles: options.requiredSignatureRoles }) });

}


describe('poi-histories.json: histories the generator signed, what they take and refuse', () => {

    for (const vector of histories.replays) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            // The replay checks the content; who may sign commits and checkpoints is the verifier's business, not its.
            expect(vector.commitAndCheckpointSignatures).toBe('unchecked');

            const documentOf = (step: { document?: string }) => historyDocument(vector.history, step.document);
            const options    = vector.requiredSignatureRoles === undefined ? {} : { requiredSignatureRoles: vector.requiredSignatureRoles };

            if (vector.expected === 'accepted') {
                // Pinned: a known deviation still refuses it. Once it is taken, remove the marker in the generator.
                if (deviates(vector))
                    expect(() => replay(vector.steps, documentOf, options)).toThrow();
                else if (isLinearAppendPrefix(vector.history, vector.steps))
                    prefixSnapshotOf(vector.history, vector.steps, options);
                else
                    replay(vector.steps, documentOf, options);
                return;
            }

            const before  = vector.steps.slice(0, -1);
            const last    = vector.steps.at(-1);

            if (last === undefined || vector.control === undefined)
                throw new Error(`The refusal ${vector.id} names no step to refuse, or no control`);

            // The control: in place of the refused document, the one refused but for what the replay is about is taken, or
            // the step with the fields it gives otherwise.
            const controlStep = (typeof vector.control === 'string' ? { ...last, document: vector.control } : { ...last, ...vector.control }) as ReplayStep;
            const controlKey  = JSON.stringify([ vector.history, options.requiredSignatureRoles ?? null, before, controlStep ]);
            let controlOutcome = controlOutcomes.get(controlKey);

            if (controlOutcome === undefined) {
                try {
                    if (before.length === 0)
                        replayStep(undefined, controlStep, documentOf, options);
                    else
                        replayStep(historyFromPrefix(vector.history, before, options), controlStep, documentOf, options);
                    controlOutcome = { ok: true };
                }
                catch (error) {
                    controlOutcome = { ok: false, error };
                }
                controlOutcomes.set(controlKey, controlOutcome);
            }

            if (!controlOutcome.ok)
                throw controlOutcome.error;

            const current = before.length === 0 ? undefined : historyFromPrefix(vector.history, before, options);

            if (deviates(vector)) {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                replayStep(current, last, documentOf, options);
                return;
            }

            // Refused for what the vector is about, where it names it.
            expectRefusal(() => replayStep(current, last, documentOf, options), vector);

        });

    }

});


describe('poi-histories.json: snapshots of another server, a history started from them only anchored in the trust anchor', () => {

    for (const vector of histories.anchoredSnapshots) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id} (${vector.expected}): ${vector.description}`, () => {

            // What anchors the history is checked against the trust anchor; the other signatures are the verifier's business.
            expect(vector.commitAndCheckpointSignatures).toBe('unchecked');

            if (vector.snapshot !== 'head' && vector.snapshot !== 'checkpoint')
                throw new Error(`A snapshot of a '${String(vector.snapshot)}' is not known to this harness: the vector files are newer than the harness!`);

            // As a server or client starts from another server (10.5, Anchored): from a snapshot of the head with the
            // attestations it carries, or of a checkpoint with its signatures, at the time given.
            const start = (snapshot: AnchoredSnapshotCase): History =>
                History.fromSnapshot(historyDocument(vector.history, snapshot.document),
                                     { trustAnchor: TrustAnchor.fromJSON(parseJSON(snapshot.trustAnchor)), at: snapshot.at, verifyCommit: () => undefined, verifyCheckpoint: () => undefined });

            if (vector.expected === 'accepted') {
                start(vector);
                return;
            }

            if (vector.control === undefined)
                throw new Error(`The refusal ${vector.id} names no control`);

            // The control: the snapshot, the trust anchor and the time, what the vector is about given otherwise, taken.
            start(vector.control);

            if (deviates(vector)) {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                start(vector);
                return;
            }

            // Refused for what the vector is about, where it names it.
            expectRefusal(() => start(vector), vector);

        });

    }

});


describe('poi-histories.json: conflicting tips and quorum-anchored head selection (5.3)', () => {

    for (const vector of histories.headSelections) {

        it.skipIf(skipReason(vector) !== undefined)(`${vector.id}: ${vector.description}`, () => {

            const select = ({ root, commits, checkpoints, attestations }: Pick<HeadSelectionVector, 'root' | 'commits' | 'checkpoints' | 'attestations'>) => {
                const attestDoc = attestations === undefined ? [] : historyDocument(vector.history, attestations);
                return selectCanonicalHead({
                    root:          historyDocument(vector.history, root),
                    commits:       commits.map(name => historyDocument(vector.history, name)),
                    checkpoints:   (checkpoints ?? []).map(name => historyDocument(vector.history, name)),
                    attestations:  isArray(attestDoc) ? attestDoc : [],
                    at:            vector.at,
                });
            };

            if (vector.expected === 'accepted') {
                // Pinned: a known deviation still chooses otherwise, or refuses. Once it chooses as the vector says, remove the marker in the generator.
                if (deviates(vector)) {
                    let chosen: unknown;
                    try { chosen = select(vector); } catch { chosen = undefined; }
                    expect(chosen).not.toEqual(vector.result);
                }
                else
                    expect(select(vector)).toEqual(vector.result);
                return;
            }

            if (vector.control === undefined)
                throw new Error(`The refusal ${vector.id} names no control`);

            // The control: the same head selection, what the vector is about given otherwise, is taken.
            select({ ...vector, ...vector.control });

            if (deviates(vector)) {
                // Pinned: the known deviation still holds. Once it is refused, remove the marker in the generator.
                select(vector);
                return;
            }

            // Refused for what the vector is about, where it names it.
            expectRefusal(() => select(vector), vector);

        });

    }

});
