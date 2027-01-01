// The part of Lucinda.Storage.Browser that talks to IndexedDB.
const records = 'records';

const result = request => new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
});

// "strict" makes the browser write to the disk before the transaction counts as complete. Otherwise a power failure could bring back an old
// state, and a key would be used twice.
const change = (database, action) => new Promise((resolve, reject) => {
    const transaction = database.transaction(records, 'readwrite', { durability: 'strict' });
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error);
    transaction.onabort = () => reject(transaction.error ?? new Error('The browser has cancelled the transaction.'));
    action(transaction.objectStore(records));
});

const read = (database, action) => result(action(database.transaction(records, 'readonly').objectStore(records)));

export const open = async name => {
    const request = indexedDB.open(name, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(records);
    const database = await result(request);

    // Lets the application delete the database in another tab.
    database.onversionchange = () => database.close();
    return database;
};

export const persist = async () => await navigator.storage?.persist?.() ?? false;

export const store = (database, name, data) => change(database, all => all.put(new Uint8Array(data), name));

export const load = async (database, name) => {
    const data = await read(database, all => all.get(name));
    return data === undefined ? null : { data };
};

export const remove = (database, name) => change(database, all => all.delete(name));

export const list = async database => (await read(database, all => all.getAllKeys())).join('\n');

export const close = database => database.close();
