import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default {
  base: '/crypto-lab-mac-race/',
  // Python in the Attack Challenge: Pyodide is self-hosted under pyodide/ (no CDN),
  // and the take-home kit is zipped from python/ at build time.
  plugins: [pyodideAssets(), pythonKit({ fileName: 'mac-race-python-kit.zip', prefix: 'mac-race-python-kit' })],
  build: {
    rollupOptions: {
      input: {
        index: 'index.html', // keeps the entry chunk named index-<hash>.js, which fleet tools and scripts look for
        worksheet: 'worksheets/index.html',
        worksheetInstructor: 'worksheets/instructor.html',
      },
    },
  },
};
