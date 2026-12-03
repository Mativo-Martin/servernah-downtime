import type { MetadataRoute } from 'next';

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: 'Servernah Cloud',
    short_name: 'Servernah',
    description: 'Servernah Cloud maintenance status page',
    start_url: '/',
    display: 'standalone',
    theme_color: '#292563',
    background_color: '#1b2157',
    icons: [
      {
        src: '/icons/android-chrome-192x192.png',
        sizes: '192x192',
        type: 'image/png',
      },
      {
        src: '/icons/android-chrome-512x512.png',
        sizes: '512x512',
        type: 'image/png',
      },
    ],
  };
}
