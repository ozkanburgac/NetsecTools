declare module 'better-sqlite3' {
  export interface RunResult {
    changes: number;
    lastInsertRowid: number | bigint;
  }

  export interface Statement<BindParameters extends unknown[] = any[]> {
    run(...params: BindParameters): RunResult;
    get(...params: BindParameters): any;
    all(...params: BindParameters): any[];
  }

  export interface Options {
    readonly?: boolean;
    fileMustExist?: boolean;
    timeout?: number;
  }

  export default class Database {
    constructor(filename: string, options?: Options);
    pragma(source: string): any;
    exec(source: string): this;
    prepare<BindParameters extends unknown[] = any[]>(source: string): Statement<BindParameters>;
    transaction<F extends (...args: any[]) => any>(fn: F): F;
    close(): this;
  }
}
