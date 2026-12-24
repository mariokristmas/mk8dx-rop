export interface Logger {
  info(message: string): void;
  debug(message: string): void;
}

export class ConsoleLogger implements Logger {
  verboseEnabled: boolean;

  constructor(verbose: boolean) {
    this.verboseEnabled = verbose;
  }

  info(message: string): void {
    console.log(message);
  }

  debug(message: string): void {
    if (this.verboseEnabled) {
      console.log(`[debug] ${message}`);
    }
  }
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
