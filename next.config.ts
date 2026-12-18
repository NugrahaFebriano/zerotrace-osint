import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  serverExternalPackages: [
    "@terminal3/t3n-sdk",
    "@terminal3/t3n-client",
    "@bytecodealliance/preview2-shim",
  ],
  outputFileTracingIncludes: {
    "/api/**": [
      "./contracts/zerotrace-enclave/artifacts/*.wasm",
      "./node_modules/@terminal3/t3n-sdk/dist/wasm/**/*",
    ],
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
