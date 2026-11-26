// Serves images from the private R2 bucket. Keys are content hashes, so they can be cached forever.
export async function onRequestGet({ env, params }) {
  const key = (params.key || []).join('/');
  if (!/^[a-f0-9]{40}\.(jpg|png|webp)$/.test(key)) return new Response('Not found', { status: 404 });
  const o = await env.BUCKET.get(key);
  if (!o) return new Response('Not found', { status: 404 });
  return new Response(o.body, { headers: {
    'Content-Type': (o.httpMetadata && o.httpMetadata.contentType) || 'image/jpeg',
    'Cache-Control': 'public, max-age=31536000, immutable',
    'ETag': o.httpEtag,
    'X-Content-Type-Options': 'nosniff'
  } });
}
