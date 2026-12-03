import Image from 'next/image';

/**
 * Full-viewport decorative background delivered via Next.js Image optimization
 * (automatic AVIF/WebP negotiation, responsive srcset, and head preload).
 */
export function BackgroundBackdrop() {
  return (
    <div className="backdrop-layer" aria-hidden="true">
      <Image
        className="backdrop-image"
        src="/images/background.webp"
        // src="/images/backdrop.png"
        alt=""
        fill
        preload
        sizes="100vw"
        quality={90}
      />
      <div className="backdrop-scrim" />
    </div>
  );
}
