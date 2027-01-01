// Records the durability of all IndexedDB transactions that change something.
const original = IDBDatabase.prototype.transaction;
let seen = [];

export const start = () => {
    seen = [];
    IDBDatabase.prototype.transaction = function (...values) {
        const transaction = original.apply(this, values);
        if (transaction.mode === 'readwrite') {
            seen.push(transaction.durability);
        }

        return transaction;
    };
};

export const stop = () => {
    IDBDatabase.prototype.transaction = original;
    return seen.join(',');
};
