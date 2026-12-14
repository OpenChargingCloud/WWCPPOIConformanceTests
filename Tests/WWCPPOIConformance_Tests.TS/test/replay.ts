/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import { expect } from 'vitest';

import { etagToText, History, isArray, type JSONValue, type SnapshotOptions } from '../../../libs/WWCP_POI.TS/src/index.ts';

import type { DocumentStep, ReplayStep } from './vectors.ts';


/** As commitAndCheckpointSignatures: "unchecked" says: content checked, snapshot unanchored, signatures taken as they are. */
const UNCHECKED: SnapshotOptions = { unanchored: true, verifyCommit: () => undefined, verifyCheckpoint: () => undefined };


/**
 * Takes one step of a replay (poi-history.json, poi-histories.json), its document given by `documentOf`, and returns the
 * history after it: throws where the history refuses it, or where the head is not the one expected.
 */
/** The roles every commit appended must be signed in, by a key the version it leads to lets sign in it (S24), if any. */
export interface ReplayOptions {
    readonly requiredSignatureRoles?: readonly string[];
}


export function replayStep(current: History | undefined, step: ReplayStep, documentOf: (step: DocumentStep) => JSONValue, options: ReplayOptions = {}): History {

    const now = (): History => {
        if (current === undefined)
            throw new Error('A replay starts with a snapshot!');
        return current;
    };

    switch (step.op) {

        case 'fromSnapshot':
            return History.fromSnapshot(documentOf(step), { ...UNCHECKED, ...(options.requiredSignatureRoles === undefined ? {} : { requiredSignatureRoles: options.requiredSignatureRoles }) });

        case 'append': {
            const commits = documentOf(step);
            if (isArray(commits))
                now().appendAll(commits);
            else
                now().append(commits);
            return now();
        }

        case 'takeCheckpoint':
            // The price statements it names, given along with it as GET …/checkpoints/{checkpointId}/priceStatements gives
            // them (12.3): a document of its own, named by the step; the status statements it names likewise (12.6).
            now().takeCheckpoint(documentOf(step), step.priceStatements === undefined && step.statusStatements === undefined ? undefined : {
                ...(step.priceStatements  === undefined ? {} : { priceStatements:  documentOf({ op: 'takeCheckpoint', document: step.priceStatements }) }),
                ...(step.statusStatements === undefined ? {} : { statusStatements: documentOf({ op: 'takeCheckpoint', document: step.statusStatements }) }) });
            return now();

        case 'startNextEpoch': {
            const next = now().startNextEpoch();
            expect(next.root.commit.id).toBe(step.genesisCommitId);
            return next;
        }

        case 'expectHead':
            expect(now().epoch.number).toBe(step.epoch);
            expect(now().head.commit.revision).toBe(step.revision);
            expect(now().head.commit.id).toBe(step.commitId);
            if (step.eTags !== undefined)
                expect(now().head.network.eTags().map(etagToText)).toEqual(step.eTags);
            return now();

    }

}

/** Takes the steps of a replay one after the other: the history after the last one. */
export const replay = (steps: readonly ReplayStep[], documentOf: (step: DocumentStep) => JSONValue, options: ReplayOptions = {}): History | undefined =>
    steps.reduce<History | undefined>((current, step) => replayStep(current, step, documentOf, options), undefined);
