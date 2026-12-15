"use client";

export function ZeroTraceLogo({
  size = 34,
  animated = true,
  showWordmark = false,
  subtitle,
}: {
  size?: number;
  animated?: boolean;
  showWordmark?: boolean;
  subtitle?: string;
}) {
  return (
    <span className="inline-flex items-center gap-2.5 select-none group">
      <span
        className="relative inline-flex items-center justify-center shrink-0"
        style={{ width: size, height: size }}
      >
        <svg
          viewBox="0 0 64 64"
          width={size}
          height={size}
          fill="none"
          aria-label="ZeroTrace Monogram"
          className="block"
        >
          {/* Matte-black chassis */}
          <rect
            x="1"
            y="1"
            width="62"
            height="62"
            fill="#000000"
            stroke="#222a1d"
            strokeWidth="1.5"
            className="transition-colors duration-200 group-hover:stroke-[#c5ff4a]/70"
          />

          {/* Upper angled Z monolith beam */}
          <path
            d="M16 14H50L44 23H26L14 36V23L16 14Z"
            fill="#C5FF4A"
            className="transition-transform duration-200 group-hover:-translate-y-[1px]"
          />

          {/* Lower angled Z counter-beam */}
          <path
            d="M50 28V41L48 50H14L20 41H38L50 28Z"
            fill="#C5FF4A"
            className="transition-transform duration-200 group-hover:translate-y-[1px]"
          />

          {/* Negative-space octagonal enclave aperture */}
          <polygon
            points="27,24 37,24 41,28 41,36 37,40 27,40 23,36 23,28"
            fill="#000000"
          />
          <polygon
            points="28.5,26.5 35.5,26.5 38.5,29.5 38.5,34.5 35.5,37.5 28.5,37.5 25.5,34.5 25.5,29.5"
            stroke="#C5FF4A"
            strokeWidth="2.2"
            fill="#000000"
          />

          {/* Core attestation pixel */}
          <rect
            x="30"
            y="30"
            width="4"
            height="4"
            fill="#C5FF4A"
            className={animated ? "zt-pulse-node" : ""}
          />
        </svg>
      </span>

      {showWordmark && (
        <span className="flex flex-col leading-none">
          <span className="mono text-[13px] font-bold tracking-[0.22em] text-white group-hover:text-ok transition-colors">
            ZERO<span className="text-ok">TRACE</span>
          </span>
          {subtitle && (
            <span className="hidden sm:block mono text-[9.5px] tracking-[0.14em] text-dim uppercase mt-1">
              {subtitle}
            </span>
          )}
        </span>
      )}
    </span>
  );
}
