// Made-up values from a seed. While make runs, the random bytes that samples.ts asks for come from
// rand and the clock stands still (a JWT holds a time). So the values of a draw rerun from its seed as
// its structure does (seeded of megabytes.ts), and a test that draws this way gives the same answer
// in every run.
export function drawn<T>(rand: () => number, make: () => T): T {
  const { crypto, Date } = globalThis
  const use = (globals: object): void => {
    for (const [name, value] of Object.entries(globals)) Object.defineProperty(globalThis, name, { value, configurable: true, writable: true })
  }
  const getRandomValues = (bytes: Uint8Array): Uint8Array => {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(rand() * 256)
    return bytes
  }
  use({ crypto: { getRandomValues }, Date: { now: () => 1_800_000_000_000 } })
  try {
    return make()
  } finally {
    use({ crypto, Date })
  }
}
