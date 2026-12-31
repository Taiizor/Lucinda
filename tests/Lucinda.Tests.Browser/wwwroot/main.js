import { dotnet } from './_framework/dotnet.js';

const filter = new URLSearchParams(location.search).get('arg') ?? '';
const { getConfig, runMain } = await dotnet.create();
console.log(`Exit code: ${await runMain(getConfig().mainAssemblyName, [filter])}`);
