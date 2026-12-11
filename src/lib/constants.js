// Not a secret: the Mapbox style (theme) to render. Change freely.
export const MAPBOX_STYLE = 'mapbox://styles/robertegelund/ck66n56dx00r31in057j6r7qt';

/**
 * The world view on the front page, both at start and when going Home. The pitch
 * is the same as on the continents, so Home looks the same however you got there.
 * @type {{ center: [number, number], zoom: number, pitch: number }}
 */
export const HOME_VIEW = { center: [17.525, 23.074], zoom: 2, pitch: 40 };

export const COUNTRY_ZOOM = 4;

/** Screens up to this width get the stacked mobile layout. */
export const NARROW_QUERY = '(max-width: 760px)';
