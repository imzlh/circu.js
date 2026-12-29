// tests/tests/sqlite3.js - SQLite3 module tests

const sqlite3 = import.meta.use('sqlite3');
const fs = import.meta.use('fs');
const os = import.meta.use('os');

function assertThrows(fn, messagePart) {
    let error;
    try {
        fn();
    } catch (caught) {
        error = caught;
    }
    assert(error !== undefined, `expected an exception containing ${messagePart}`);
    assert(String(error).toLowerCase().includes(messagePart.toLowerCase()),
        `exception ${String(error)} does not contain ${messagePart}`);
}

// ========== Database Open/Close ==========
await test('sqlite3.open - create in-memory database', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    assert(db, 'Should create database handle');
    db.close();
});

await test('sqlite3.open - with flags', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    assert(db, 'Should create database handle');
    db.close();
});

await test('sqlite3 constants', () => {
    assertEquals(typeof sqlite3.O_CREATE, 'number', 'O_CREATE should be defined');
    assertEquals(typeof sqlite3.O_READONLY, 'number', 'O_READONLY should be defined');
    assertEquals(typeof sqlite3.O_READWRITE, 'number', 'O_READWRITE should be defined');
    assertEquals(typeof sqlite3.O_MEMORY, 'number', 'O_MEMORY should be defined');
});

await test('sqlite3 errors - symbolic names match native result codes', () => {
    const database = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    try {
        database.exec('CREATE TABLE item(id INTEGER PRIMARY KEY, value TEXT UNIQUE); CREATE TABLE strict_item(value INTEGER) STRICT');
        database.exec("INSERT INTO item VALUES (1, 'first')");
        for (const [sql, name] of [
            ['SELECT * FROM absent', 'SQLITE_ERROR'],
            ["INSERT INTO item VALUES (1, 'second')", 'SQLITE_CONSTRAINT_PRIMARYKEY'],
            ["INSERT INTO item VALUES (2, 'first')", 'SQLITE_CONSTRAINT_UNIQUE'],
            ["INSERT INTO strict_item VALUES ('text')", 'SQLITE_CONSTRAINT_DATATYPE'],
        ]) {
            let failure;
            try { database.exec(sql); } catch (error) { failure = error; }
            assert(failure instanceof Error);
            assertEquals(sqlite3.errorCodeName(failure.errno), name);
            assertEquals(failure.code, undefined);
        }
        assertEquals(sqlite3.errorCodeName(0), 'SQLITE_OK');
        for (const code of [-1, 999999, 2 ** 32, 1.5, NaN, Infinity]) {
            assertEquals(sqlite3.errorCodeName(code), undefined);
        }
        assertThrows(() => sqlite3.errorCodeName(), 'requires a result code');
    } finally {
        database.close();
    }
});

await test('sqlite3.filename - live schema paths survive cwd changes and detach', () => {
    const directory = `${os.tmpDir}/cno-sqlite-filename-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const originalCwd = os.cwd;
    let database;
    fs.mkdir(directory, 0o700);
    try {
        os.chdir(directory);
        database = sqlite3.open('main.db', sqlite3.O_CREATE | sqlite3.O_READWRITE);
        const attach = database.prepare('ATTACH DATABASE ? AS attached');
        try {
            attach.run(['attached.db']);
        } finally {
            attach.finalize();
        }
        const mainPath = fs.realpath('main.db');
        const attachedPath = fs.realpath('attached.db');
        database.exec("ATTACH DATABASE ':memory:' AS memory; CREATE TEMP TABLE item(value)");
        os.chdir(originalCwd);
        assertEquals(database.filename(), mainPath);
        assertEquals(database.filename(undefined), mainPath);
        assertEquals(database.filename('MAIN'), mainPath);
        assertEquals(database.filename('attached'), attachedPath);
        assertEquals(database.filename('memory'), null);
        assertEquals(database.filename('temp'), null);
        assertEquals(database.filename('missing'), null);
        const retainedPath = database.filename('attached');
        database.exec('DETACH DATABASE attached');
        assertEquals(database.filename('attached'), null);
        assertEquals(retainedPath, attachedPath);
        database.close();
        assertThrows(() => database.filename(), 'database closed');
    } finally {
        os.chdir(originalCwd);
        database?.close();
        for (const name of fs.readdir(directory)) {
            fs.unlink(`${directory}/${name}`);
        }
        fs.rmdir(directory);
    }
});

await test('sqlite3.filename - schema conversion can close the database', () => {
    const database = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    try {
        assertEquals(database.filename(), null);
        assertThrows(() => database.filename({
            toString() {
                database.close();
                return 'main';
            },
        }), 'database closed');
    } finally {
        database.close();
    }
});

await test('sqlite3.backupTo - lock failures release resources and allow retry', () => {
    const directory = `${os.tmpDir}/cno-sqlite-backup-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const destinationPath = `${directory}/destination.db`;
    let source;
    let destination;
    fs.mkdir(directory, 0o700);
    try {
        source = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
        source.exec('CREATE TABLE item(value); INSERT INTO item VALUES (7); BEGIN IMMEDIATE; INSERT INTO item VALUES (8)');
        let lockedError;
        try {
            source.backupTo(destinationPath);
        } catch (error) {
            lockedError = error;
        }
        assert(lockedError?.errno === 5 || lockedError?.errno === 6);
        assertEquals(source.inTransaction(), true);
        source.exec('ROLLBACK');
        assert(source.backupTo(destinationPath) > 0);

        destination = sqlite3.open(destinationPath, sqlite3.O_READWRITE);
        destination.exec('BEGIN IMMEDIATE; INSERT INTO item VALUES (9)');
        let busyError;
        try {
            source.backupTo(destinationPath);
        } catch (error) {
            busyError = error;
        }
        assertEquals(busyError?.errno, 5);
        assertEquals(destination.inTransaction(), true);
        destination.exec('ROLLBACK');
        source.exec('INSERT INTO item VALUES (10)');
        assert(source.backupTo(destinationPath) > 0);
        const statement = destination.prepare('SELECT value FROM item ORDER BY value');
        try {
            const rows = statement.all();
            assertEquals(rows.length, 2);
            assertEquals(rows[0].value, 7);
            assertEquals(rows[1].value, 10);
        } finally {
            statement.finalize();
        }
    } finally {
        destination?.close();
        source?.close();
        for (const name of fs.readdir(directory)) {
            fs.unlink(`${directory}/${name}`);
        }
        fs.rmdir(directory);
    }
});

await test('sqlite3.createBackup - incremental ownership survives source closure and cancellation', () => {
    const directory = `${os.tmpDir}/cno-sqlite-incremental-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const flags = sqlite3.O_CREATE | sqlite3.O_READWRITE;
    let source;
    let target;
    let backup;
    fs.mkdir(directory, 0o700);
    try {
        source = sqlite3.open(':memory:', flags);
        source.exec('PRAGMA page_size=512; CREATE TABLE item(value); INSERT INTO item VALUES (randomblob(6000)); BEGIN; INSERT INTO item VALUES (1)');
        backup = source.createBackup(`${directory}/complete.db`);
        assertEquals(backup.step(1).busy, true);
        source.exec('ROLLBACK');
        let progress = backup.step(1);
        assertEquals(progress.done, false);
        assertEquals(progress.busy, false);
        assert(progress.remainingPages > 0);
        source.close();
        assertThrows(() => source.exec('SELECT 1'), 'database closed');
        const total = progress.totalPages;
        for (let count = 0; !progress.done && count <= total; count++) {
            progress = backup.step(1);
        }
        assertEquals(progress.done, true);
        assertEquals(progress.remainingPages, 0);
        backup.finish();
        backup.finish();
        assertThrows(() => backup.step(), 'finished');
        target = sqlite3.open(`${directory}/complete.db`, flags);
        const statement = target.prepare('SELECT count(*) AS total FROM item');
        try {
            assertEquals(statement.get().total, 1);
        } finally {
            statement.finalize();
        }
        target.close();

        source = sqlite3.open(':memory:', flags);
        source.exec('PRAGMA page_size=512; CREATE TABLE item(value); INSERT INTO item VALUES (randomblob(6000))');
        backup = source.createBackup(`${directory}/cancelled.db`);
        assertEquals(backup.step(1).done, false);
        assertThrows(() => backup.step({ valueOf() { backup.finish(); return 1; } }), 'finished');
        target = sqlite3.open(`${directory}/cancelled.db`, flags);
        target.exec('CREATE TABLE after_cancel(value)');
        target.close();

        const closed = sqlite3.open(':memory:', flags);
        try {
            assertThrows(() => closed.createBackup({
                toString() { closed.close(); return `${directory}/coercion.db`; },
            }), 'database closed');
        } finally {
            closed.close();
        }

        for (let index = 0; index < 8; index++) {
            const filename = `${directory}/collected-${index}.db`;
            (() => {
                const owner = sqlite3.open(':memory:', flags);
                owner.exec('PRAGMA page_size=512; CREATE TABLE item(value); INSERT INTO item VALUES (randomblob(6000))');
                const abandoned = owner.createBackup(filename);
                assertEquals(abandoned.step(1).done, false);
                owner.backup = abandoned;
                abandoned.self = abandoned;
                if (index % 2 === 0) owner.close();
            })();
            import.meta.use('engine').gc.run();
            target = sqlite3.open(filename, flags);
            target.exec('CREATE TABLE after_collection(value)');
            target.close();
        }
    } finally {
        backup?.finish();
        target?.close();
        source?.close();
        for (const name of fs.readdir(directory)) fs.unlink(`${directory}/${name}`);
        fs.rmdir(directory);
    }
});

const sessionProbe = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
const sessionsAvailable = typeof sessionProbe.createSession === 'function';
sessionProbe.close();
if (sessionsAvailable) {
    await test('sqlite3 sessions - snapshots, callback ownership and close invalidation', () => {
        const flags = sqlite3.O_CREATE | sqlite3.O_READWRITE;
        const source = sqlite3.open(':memory:', flags);
        const target = sqlite3.open(':memory:', flags);
        let session;
        try {
            source.exec('CREATE TABLE item(id INTEGER PRIMARY KEY, value TEXT)');
            target.exec('CREATE TABLE item(id INTEGER PRIMARY KEY, value TEXT)');
            session = source.createSession();
            source.exec("INSERT INTO item VALUES (1, 'first')");
            const bytes = session.changeset();
            assert(bytes.length > 0);
            assert(session.patchset().length > 0);
            assertEquals(target.applyChangeset(bytes, function(name) {
                assertEquals(this, null);
                assertEquals(name, 'item');
                bytes.fill(0);
                return true;
            }), true);
            const snapshot = session.changeset();
            assertEquals(target.applyChangeset(snapshot), false);
            assertEquals(target.applyChangeset(snapshot, undefined, () => 0), true);
            const marker = { failed: true };
            let caught;
            try { target.applyChangeset(snapshot, undefined, () => { throw marker; }); }
            catch (error) { caught = error; }
            assertEquals(caught, marker);
            assertEquals(target.applyChangeset(snapshot, undefined, () => {
                assertThrows(() => target.close(), 'cannot be closed');
                return 0;
            }), true);
            source.close();
            assertThrows(() => session.changeset(), 'session is not open');
            session.close();
            session.close();
        } finally {
            session?.close();
            target.close();
            source.close();
        }
        for (let index = 0; index < 8; index++) {
            (() => {
                const owner = sqlite3.open(':memory:', flags);
                owner.exec('CREATE TABLE item(id PRIMARY KEY)');
                const orphan = owner.createSession();
                owner.session = orphan;
                orphan.self = orphan;
                owner.exec('INSERT INTO item VALUES (1)');
                if (index % 2 === 0) owner.close();
            })();
            import.meta.use('engine').gc.run();
        }
    });
}

// ========== SQL Execution ==========
await test('sqlite3.exec - basic SQL execution', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT)');
    db.exec('INSERT INTO test (name) VALUES ("hello")');
    
    db.close();
});

await test('sqlite3.exec - multiple statements', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    
    db.exec(`
        CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
        INSERT INTO users (name) VALUES ('Alice');
        INSERT INTO users (name) VALUES ('Bob');
    `);
    
    db.close();
});

// ========== Prepared Statements ==========
await test('sqlite3.prepare - create statement', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT)');
    
    const stmt = db.prepare('INSERT INTO test (name) VALUES (?)');
    assert(stmt, 'Should create statement');
    
    stmt.finalize();
    db.close();
});

await test('sqlite3.Statement.run - execute with params', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT, age INTEGER)');
    
    const stmt = db.prepare('INSERT INTO test (name, age) VALUES (?, ?)');
    stmt.run(['Alice', 30]);
    stmt.run(['Bob', 25]);
    stmt.finalize();
    
    db.close();
});

await test('sqlite3.Statement.run - with object params', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT)');
    
    const stmt = db.prepare('INSERT INTO test (name) VALUES (:name)');
    stmt.run({ ':name': 'Charlie' });
    stmt.finalize();
    
    db.close();
});

await test('sqlite3.Statement.all - fetch results', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT)');
    db.exec('INSERT INTO test (name) VALUES ("Alice")');
    db.exec('INSERT INTO test (name) VALUES ("Bob")');
    
    const stmt = db.prepare('SELECT * FROM test ORDER BY id');
    const rows = stmt.all();
    
    assert(Array.isArray(rows), 'Should return array');
    assertEquals(rows.length, 2, 'Should have 2 rows');
    assertEquals(rows[0].name, 'Alice', 'First row should be Alice');
    assertEquals(rows[1].name, 'Bob', 'Second row should be Bob');
    
    stmt.finalize();
    db.close();
});

await test('sqlite3.Statement.all - with params', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT, age INTEGER)');
    db.exec('INSERT INTO test (name, age) VALUES ("Alice", 30)');
    db.exec('INSERT INTO test (name, age) VALUES ("Bob", 25)');
    
    const stmt = db.prepare('SELECT * FROM test WHERE age > ?');
    const rows = stmt.all([27]);
    
    assertEquals(rows.length, 1, 'Should have 1 row matching condition');
    assertEquals(rows[0].name, 'Alice', 'Should be Alice');
    
    stmt.finalize();
    db.close();
});

await test('sqlite3.executeScript - binding lifetime and statement ownership', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    const sql = 'INSERT INTO items VALUES ($entry(a;b)); INSERT INTO items VALUES (?);';
    db.exec('CREATE TABLE items(value)');
    const rows = db.prepare('SELECT value FROM items ORDER BY rowid');
    let visits = 0;
    try {
        assertEquals(db.executeScript(sql, names => {
            visits++;
            assertEquals(names.length, 1);
            assertEquals(names[0], '$entry(a;b)');
            return [7];
        }), 2);
        assertEquals(visits, 1);
        assertEquals(db.executeScript(';; /* ignored */'), null);
        assertThrows(() => db.executeScript(sql, () => { throw new Error('bind failed'); }), 'bind failed');
        assertThrows(() => db.executeScript(sql, () => { db.close(); return [9]; }), 'database closed');
        assertEquals(rows.step(true)[0], 7);
        assertEquals(rows.step(true)[0], null);
        assertEquals(rows.step(true), undefined);
    } finally {
        rows.finalize();
        db.close();
    }
});

await test('sqlite3.Statement - active fetch owns its handle during callbacks', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.createFunction('inspect', 1, value => {
        assertThrows(() => statement.finalize(), 'busy executing');
        assertThrows(() => statement.reset(), 'busy executing');
        assertThrows(() => statement.step(), 'busy executing');
        return value;
    });
    const statement = db.prepare('SELECT inspect(1) AS duplicate, 2 AS duplicate UNION ALL SELECT 3, 4');
    try {
        const first = statement.step(true);
        assertEquals(first[0], 1);
        assertEquals(first[1], 2);
        assertEquals(statement.step().duplicate, 4);
        assertEquals(statement.step(), undefined);
        assertEquals(statement.values()[0][0], 1);
    } finally {
        statement.finalize();
        db.close();
    }
});

await test('sqlite3.Statement.bind - array getter can finalize during binding', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    const stmt = db.prepare('SELECT ? AS first, ? AS second');
    const params = [1, 2];
    Object.defineProperty(params, 1, {
        get() {
            stmt.finalize();
            return 2;
        },
    });

    assertThrows(() => stmt.bind(params), 'finalized');
    db.close();
});

await test('sqlite3.Statement.all - object getter can finalize during binding', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    const stmt = db.prepare('SELECT :first AS first, :second AS second');
    const params = {
        ':first': 1,
        get ':second'() {
            stmt.finalize();
            return 2;
        },
    };

    assertThrows(() => stmt.all(params), 'finalized');
    db.close();
});

// ========== Data Types ==========
await test('sqlite3 - various data types', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE types (int_val INTEGER, real_val REAL, text_val TEXT, blob_val BLOB, null_val)');
    
    const blob = new Uint8Array([1, 2, 3, 4, 5]);
    const stmt = db.prepare('INSERT INTO types VALUES (?, ?, ?, ?, ?)');
    stmt.run([42, 3.14, 'hello', blob, null]);
    stmt.finalize();
    
    const select = db.prepare('SELECT * FROM types');
    const rows = select.all();
    
    assertEquals(rows[0].int_val, 42, 'Integer should match');
    assertEquals(rows[0].real_val, 3.14, 'Real should match');
    assertEquals(rows[0].text_val, 'hello', 'Text should match');
    assert(rows[0].blob_val instanceof Uint8Array, 'Blob should be Uint8Array');
    assertEquals(rows[0].null_val, null, 'Null should be null');
    
    select.finalize();
    db.close();
});

// ========== Transaction Support ==========
await test('sqlite3 - transaction support', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER)');
    
    // Test inTransaction
    assertEquals(db.inTransaction(), false, 'Should not be in transaction initially');
    
    db.exec('BEGIN');
    assertEquals(db.inTransaction(), true, 'Should be in transaction after BEGIN');
    
    db.exec('INSERT INTO test (value) VALUES (1)');
    db.exec('COMMIT');
    assertEquals(db.inTransaction(), false, 'Should not be in transaction after COMMIT');
    
    db.close();
});

// ========== Statement Finalize ==========
await test('sqlite3.Statement.finalize - cleanup', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY)');
    
    const stmt = db.prepare('INSERT INTO test (id) VALUES (?)');
    stmt.run([1]);
    stmt.finalize();
    
    // Should be able to create new statement after finalizing
    const stmt2 = db.prepare('SELECT * FROM test');
    const rows = stmt2.all();
    assertEquals(rows.length, 1, 'Should have 1 row');
    stmt2.finalize();
    
    db.close();
});

// ========== Error Handling ==========
await test('sqlite3 - error on invalid SQL', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    
    try {
        db.exec('INVALID SQL SYNTAX');
        assert(false, 'Should throw for invalid SQL');
    } catch (e) {
        assert(e instanceof Error, 'Should throw Error');
    }
    
    db.close();
});

await test('sqlite3 - error on constraint violation', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY)');
    db.exec('INSERT INTO test (id) VALUES (1)');
    
    try {
        db.exec('INSERT INTO test (id) VALUES (1)');
        assert(false, 'Should throw for duplicate primary key');
    } catch (e) {
        assert(e instanceof Error, 'Should throw Error');
    }
    
    db.close();
});

await test('sqlite3 - error on missing table', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    
    try {
        db.exec('SELECT * FROM nonexistent_table');
        assert(false, 'Should throw for missing table');
    } catch (e) {
        assert(e instanceof Error, 'Should throw Error');
    }
    
    db.close();
});

// ========== Statement.expand ==========
await test('sqlite3.Statement.expand - get expanded SQL', () => {
    const db = sqlite3.open(':memory:', sqlite3.O_CREATE | sqlite3.O_READWRITE);
    db.exec('CREATE TABLE test (id INTEGER PRIMARY KEY, name TEXT)');
    
    const stmt = db.prepare('INSERT INTO test (id, name) VALUES (?, ?)');
    stmt.run([1, 'test']);
    
    const expanded = stmt.expand();
    assertEquals(typeof expanded, 'string', 'Should return string');
    
    stmt.finalize();
    db.close();
});
