import { describe, expect, it } from 'vitest';
import {
    parseProfilesViewState,
    toProfilesSearchParams,
    updateProfilesViewState,
} from './profilesViewState';

describe('profilesViewState', () => {
    it('parses defaults for empty params', () => {
        expect(parseProfilesViewState(new URLSearchParams())).toEqual({
            groupBy: 'host',
            page: 1,
            pageSize: 20,
            search: undefined,
        });
    });

    it('round-trips a non-default state through the URL', () => {
        const state = parseProfilesViewState(new URLSearchParams(
            'group=vuln&page=3&pageSize=50&search=8080',
        ));
        expect(state).toEqual({
            groupBy: 'vuln',
            page: 3,
            pageSize: 50,
            search: '8080',
        });
        expect(parseProfilesViewState(toProfilesSearchParams(state))).toEqual(state);
    });

    it('falls back on invalid values', () => {
        const state = parseProfilesViewState(new URLSearchParams('group=nope&page=0&pageSize=9999'));
        expect(state.groupBy).toBe('host');
        expect(state.page).toBe(1);
        expect(state.pageSize).toBe(20);
    });

    it('resets page on group or search changes but keeps it on paging', () => {
        const base = parseProfilesViewState(new URLSearchParams('page=4'));
        expect(updateProfilesViewState(base, { page: 5 }).page).toBe(5);
        expect(updateProfilesViewState(base, { pageSize: 50 }).page).toBe(4);
        expect(updateProfilesViewState(base, { groupBy: 'web' }).page).toBe(1);
        expect(updateProfilesViewState(base, { search: '443' }).page).toBe(1);
    });
});
