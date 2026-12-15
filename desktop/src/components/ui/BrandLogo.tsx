interface BrandLogoProps {
  className?: string;
}

export function BrandLogo({ className = "h-6 w-6" }: BrandLogoProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 512 512"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <rect
        x="24"
        y="24"
        width="464"
        height="464"
        rx="112"
        fill="#141518"
        stroke="rgba(255,255,255,0.22)"
        strokeWidth="10"
      />
      <path
        d="M156 120H308L388 200V364C388 379.464 375.464 392 360 392H156C140.536 392 128 379.464 128 364V148C128 132.536 140.536 120 156 120Z"
        fill="#FFFFFF"
      />
      <path
        d="M308 120L388 200H328C316.954 200 308 191.046 308 180V120Z"
        fill="#141518"
        fillOpacity="0.28"
      />
      <circle cx="258" cy="236" r="36" fill="#141518" />
      <path d="M238 258H278L288 342H228L238 258Z" fill="#141518" />
    </svg>
  );
}
