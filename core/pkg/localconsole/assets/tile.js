// The one object of this page: a hexagon of paper on a wooden edge, laid next
// to the one before it. A stopped act is a block of ink, one that waits is
// orange, a missing one leaves its place empty. One that is out of the ordinary
// carries the stripes of a road barrier.
import { s } from './dom.js';

const top = 'M24 3L43 13V33L24 43L5 33V13Z';
const left = 'M5 33L24 43V51L5 41Z';
const right = 'M43 33L24 43V51L43 41Z';
// Bands that run up to the right, cut to the six sides.
const stripes = 'M5 21L36 9L24 3L5 13ZM5 33L43 19V13L42 12.4L5 27ZM17 39.3L43 30V24.5L10.5 35.9ZM24 43L43 33L26 39.5Z';
const signs = {
  allowed: 'M16 23.5l5.5 5.5L32.5 18',
  stopped: 'M16 23h16',
  waiting: 'M20 17v12M28 17v12',
};

export function tile(look, size, odd) {
  if (look === 'hole' || look === 'empty') {
    return s('svg', { viewBox: '0 0 48 54', width: size, height: size * 1.125, class: `tile tile-${look}`, 'aria-hidden': 'true' },
      s('path', { d: 'M24 7L43 17V37L24 47L5 37V17Z', class: 'tile-place' }));
  }
  return s('svg', { viewBox: '0 0 48 54', width: size, height: size * 1.125, class: `tile tile-${look} ${odd && look !== 'stopped' ? 'tile-odd' : ''}`, 'aria-hidden': 'true' },
    s('path', { d: left, class: 'tile-left' }), s('path', { d: right, class: 'tile-right' }), s('path', { d: top, class: 'tile-top' }),
    odd && look !== 'stopped' ? s('path', { d: stripes, class: 'tile-stripes' }) : signs[look] && s('path', { d: signs[look], class: 'tile-sign' }));
}
