/** solc-js ships no type declarations; this covers only what compile.ts uses. */
declare module "solc" {
  const solc: {
    compile(input: string): string;
  };
  export default solc;
}
