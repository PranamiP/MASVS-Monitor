// The Python functions live in api/*.py. Vercel serves them itself; anywhere else
// (npm run dev, next start) /api/* is forwarded to tool/dev.py, which runs the same files.
const PY = `http://127.0.0.1:${process.env.PY_PORT || 5328}`;

export default {
  experimental: { serverActions: { bodySizeLimit: "5mb" } },
  async rewrites() {
    return process.env.VERCEL ? [] : [{ source: "/api/:path*", destination: `${PY}/api/:path*` }];
  },
};
