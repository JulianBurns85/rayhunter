import { defineConfig } from 'vitest/config';
import { sveltekit } from '@sveltejs/kit/vite';
import adapter from '@sveltejs/adapter-static';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
    server: {
        proxy: {
            '/api': {
                target: process.env.API_TARGET || 'http://localhost:8080',
                changeOrigin: true,
                secure: false,
                configure: (proxy, _options) => {
                    proxy.on('error', (err, _req, _res) => {
                        console.log('proxy err:', err);
                    });
                    proxy.on('proxyReq', (proxyReq, req, _res) => {
                        console.log('Sending Request to the Target:', req.method, req.url);
                    });
                    proxy.on('proxyRes', (proxyRes, req, _res) => {
                        console.log(
                            'Received Response from the Target:',
                            proxyRes.statusCode,
                            req.url
                        );
                    });
                },
            },
        },
    },
    plugins: [
        tailwindcss(),
        sveltekit({
            adapter: adapter({
                pages: 'build',
                assets: 'build',
                fallback: undefined,
                precompress: false,
                strict: true,
            }),
            alias: {
                $lib: 'src/lib',
            },
            output: {
                bundleStrategy: 'inline',
            },
            version: {
                name: process.env.GITHUB_SHA || 'dev',
            },
        }),
    ],
    build: {
        assetsInlineLimit: Infinity,
    },
    test: {
        include: ['src/**/*.{test,spec}.{js,ts}'],
    },
});
