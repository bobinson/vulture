import { HDNode } from "@ethersproject/hdnode";

export const node = (phrase: string) => HDNode.fromMnemonic(phrase);
