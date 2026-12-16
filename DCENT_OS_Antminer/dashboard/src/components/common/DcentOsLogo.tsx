import React from 'react';

/* ─────────────────────────────────────────────────────────────────────────
   DCENT_OS brand mark — industrial cypherpunk 3-node hexagonal lattice +
   geometric ASIC die core + monospace DCENT_OS_ wordmark.

   Zero glossy Apple spheres, zero <feGaussianBlur> filter thrashing, zero
   external fonts. Honors prefers-reduced-motion. Exports DcentOsLogo (340:120)
   and DcentOsIcon (square) with .dcent-logo-underscore bound to --accent.
   ───────────────────────────────────────────────────────────────────────── */

const LATTICE_NODES = [
  { x: 34, y: 46 },
  { x: 72, y: 46 },
  { x: 53, y: 79 },
] as const;

function LatticeMark({ idp, originX, originY }: { idp: string; originX: number; originY: number }) {
  return (
    <g
      className={`${idp}-lattice`}
      style={{
        transformBox: 'view-box',
        transformOrigin: `${originX}px ${originY}px`,
      } as React.CSSProperties}
    >
      {/* Outer hexagonal sovereign frame */}
      <polygon
        points="53,22 83,39.5 83,74.5 53,92 23,74.5 23,39.5"
        fill="none"
        stroke={`url(#${idp}-amber)`}
        strokeWidth="2.2"
        strokeLinejoin="miter"
        opacity="0.88"
      />
      {/* Internal triangular ASIC lattice traces */}
      <polygon
        points="34,46 72,46 53,79"
        fill="rgba(250,165,0,0.08)"
        stroke={`url(#${idp}-amber)`}
        strokeWidth="2"
        strokeLinejoin="miter"
      />
      {/* Radial bus traces from hex vertices to die nodes */}
      <g stroke="#FAA500" strokeWidth="1.4" opacity="0.55">
        <line x1="23" y1="39.5" x2="34" y2="46" />
        <line x1="83" y1="39.5" x2="72" y2="46" />
        <line x1="53" y1="92" x2="53" y2="79" />
      </g>
      {/* Center geometric ASIC core diamond */}
      <polygon
        points="53,51 60,58 53,65 46,58"
        fill="#070710"
        stroke="#FFC94D"
        strokeWidth="1.8"
      />
      {/* Three geometric particle nodes (faceted hexes — crisp, zero blur) */}
      {LATTICE_NODES.map((n, i) => (
        <g key={i} transform={`translate(${n.x}, ${n.y})`}>
          <polygon
            points="0,-9 8,-4.5 8,4.5 0,9 -8,4.5 -8,-4.5"
            fill={`url(#${idp}-amber)`}
            stroke="#070710"
            strokeWidth="1.8"
          />
          <rect x="-2" y="-2" width="4" height="4" fill="#070710" />
        </g>
      ))}
    </g>
  );
}

/**
 * DCENT_OS full logo — geometric 3-node lattice + industrial monospace wordmark.
 * Aspect ratio 340:120 preserved so callers do not shift.
 */
export function DcentOsLogo({ width = 170 }: { width?: number }) {
  const height = Math.round(width * (120 / 340));
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 340 120"
      width={width}
      height={height}
      role="img"
      aria-label="DCENT_OS logo"
    >
      <defs>
        <linearGradient id="logo-amber" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#FFC94D" />
          <stop offset="52%" stopColor="#FAA500" />
          <stop offset="100%" stopColor="#FA6700" />
        </linearGradient>
        <style>{`
          @keyframes logo-lattice-spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
          @keyframes logo-cursor-blink { 0%,49% { opacity: 1; } 50%,100% { opacity: 0.22; } }
          .logo-lattice { animation: logo-lattice-spin 28s linear infinite; }
          .logo-cursor { animation: logo-cursor-blink 1.4s steps(2, end) infinite; }
          @media (prefers-reduced-motion: reduce) { .logo-lattice, .logo-cursor { animation: none; } }
        `}</style>
      </defs>

      <LatticeMark idp="logo" originX={53} originY={57} />

      <text
        x="104"
        y="73"
        fontFamily="'JetBrains Mono', ui-monospace, Consolas, monospace"
        fontSize="38"
        fontWeight="800"
        letterSpacing="1.5"
        fill="#f5f5f7"
      >
        DCENT
      </text>
      <rect
        x="230"
        y="69"
        width="16"
        height="4"
        fill="#FAA500"
        className="dcent-logo-underscore"
      />
      <text
        x="251"
        y="73"
        fontFamily="'JetBrains Mono', ui-monospace, Consolas, monospace"
        fontSize="38"
        fontWeight="800"
        letterSpacing="1.5"
        fill="#f5f5f7"
      >
        OS
      </text>
      <rect
        x="306"
        y="69"
        width="12"
        height="4"
        fill="#FAA500"
        className="dcent-logo-underscore logo-cursor"
      />
    </svg>
  );
}

/**
 * DCENT_OS mark only — geometric 3-node lattice for sidebars and compact chrome.
 */
export function DcentOsIcon({ size = 32 }: { size?: number }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="17 19 72 76"
      width={size}
      height={size}
      role="img"
      aria-label="DCENT_OS"
    >
      <defs>
        <linearGradient id="icon-amber" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#FFC94D" />
          <stop offset="52%" stopColor="#FAA500" />
          <stop offset="100%" stopColor="#FA6700" />
        </linearGradient>
        <style>{`
          @keyframes icon-lattice-spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
          .icon-lattice { animation: icon-lattice-spin 28s linear infinite; }
          @media (prefers-reduced-motion: reduce) { .icon-lattice { animation: none; } }
        `}</style>
      </defs>
      <LatticeMark idp="icon" originX={53} originY={57} />
    </svg>
  );
}
