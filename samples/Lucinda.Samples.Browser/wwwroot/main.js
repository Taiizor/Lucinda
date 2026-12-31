import { dotnet } from './_framework/dotnet.js';

// PBKDF2 of the browser gives the same key as Pbkdf2KeyDerivation, but takes a fraction of the time and does not block the page.
async function deriveKey(password, salt, iterations) {
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    const algorithm = { name: 'PBKDF2', hash: 'SHA-256', salt: Uint8Array.from(atob(salt), c => c.charCodeAt(0)), iterations };
    return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.deriveBits(algorithm, material, 256))));
}

const { getConfig, runMain, setModuleImports } = await dotnet.create();
setModuleImports('main.js', { deriveKey });
console.log(`Exit code: ${await runMain(getConfig().mainAssemblyName, [])}`);
