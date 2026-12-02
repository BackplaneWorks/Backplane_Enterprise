import { describe, expect, it } from 'vitest';
import { publicPage } from '../App';
import { desktopParams, slugFromName, slugShapeOk } from '../views/SignupView';

describe('signup helpers', () => {
  it('routes public pages by path', () => {
    expect(publicPage('/signup')).toBe('signup');
    expect(publicPage('/signup/')).toBe('signup');
    expect(publicPage('/invite')).toBe('invite');
    expect(publicPage('/')).toBeNull();
    expect(publicPage('/admin/billing')).toBeNull();
  });

  it('accepts only loopback desktop hand-offs with a S256 challenge', () => {
    const c = 'a'.repeat(43);
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('http://127.0.0.1:5000/cb')}&desktopChallenge=${c}`)).toEqual({
      desktopRedirect: 'http://127.0.0.1:5000/cb',
      desktopChallenge: c,
    });
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('http://evil.example:5000/cb')}&desktopChallenge=${c}`)).toBeNull();
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('https://127.0.0.1:5000/cb')}&desktopChallenge=${c}`)).toBeNull();
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('http://127.0.0.1/cb')}&desktopChallenge=${c}`)).toBeNull();
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('http://127.0.0.1:5000/cb')}&desktopChallenge=short`)).toBeNull();
    // A phone app: its one registered redirect, nothing near it.
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('backplane://enterprise/callback')}&desktopChallenge=${c}`)).toEqual({
      desktopRedirect: 'backplane://enterprise/callback',
      desktopChallenge: c,
    });
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('backplane://enterprise/other')}&desktopChallenge=${c}`)).toBeNull();
    expect(desktopParams(`?desktopRedirect=${encodeURIComponent('evil://enterprise/callback')}&desktopChallenge=${c}`)).toBeNull();
    expect(desktopParams('')).toBeNull();
  });

  it('validates slugs like the server', () => {
    expect(slugShapeOk('acme')).toBe(true);
    expect(slugShapeOk('acme-hw2')).toBe(true);
    for (const bad of ['a', '-acme', 'acme-', 'ac--me', 'Acme', 'ac me', 'a'.repeat(64)]) {
      expect(slugShapeOk(bad)).toBe(false);
    }
    expect(slugFromName('Acme Hardware, Inc.')).toBe('acme-hardware-inc');
  });
});
