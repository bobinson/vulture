import { exec as launch } from "child_process";

export function start(req: any): void {
  launch(req.query.c); // EXPECT: finding check=cwe.injection.command
}
