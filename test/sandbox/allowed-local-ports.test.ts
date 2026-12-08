import { describe, expect, test } from 'bun:test'
import { NetworkConfigSchema } from '../../src/sandbox/sandbox-config.js'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import {
  parseWindowsSandboxError,
  WINDOWS_LOOPBACK_NO_PROXY,
  wrapCommandWithSandboxWindows,
} from '../../src/sandbox/windows-sandbox-utils.js'

describe('allowedLocalPorts config schema', () => {
  test('accepts valid port numbers 2..65535', () => {
    const parsed = NetworkConfigSchema.parse({
      allowedDomains: [],
      deniedDomains: [],
      allowedLocalPorts: [3000, 5432, 65535],
    })
    expect(parsed.allowedLocalPorts).toEqual([3000, 5432, 65535])
  })

  test('rejects port 0, port 1 (probe port), and out-of-range ports', () => {
    for (const bad of [0, 1, -1, 65536, 3000.5]) {
      const res = NetworkConfigSchema.safeParse({
        allowedDomains: [],
        deniedDomains: [],
        allowedLocalPorts: [bad],
      })
      expect(res.success).toBe(false)
    }
  })
})

describe('macOS Seatbelt allowedLocalPorts', () => {
  test('emits port-scoped bind/inbound/outbound rules without opening localhost:*', () => {
    const wrapped = wrapCommandWithSandboxMacOS({
      command: 'echo hi',
      needsNetworkRestriction: true,
      httpProxyPort: 60080,
      socksProxyPort: 60080,
      allowedLocalPorts: [5432, 3000, 5432, 60080],
      readConfig: undefined,
      writeConfig: undefined,
      binShell: process.execPath,
    })
    for (const port of [3000, 5432]) {
      expect(wrapped).toContain(
        `(allow network-bind (local ip "localhost:${port}"))`,
      )
      expect(wrapped).toContain(
        `(allow network-inbound (local ip "localhost:${port}"))`,
      )
      expect(wrapped).toContain(
        `(allow network-outbound (remote ip "localhost:${port}"))`,
      )
    }
    expect(wrapped).not.toContain('localhost:*')
    expect(wrapped).toContain('-Djava.net.preferIPv4Stack=true')
  })

  test('allowLocalBinding supersedes per-port rules', () => {
    const wrapped = wrapCommandWithSandboxMacOS({
      command: 'echo hi',
      needsNetworkRestriction: true,
      allowLocalBinding: true,
      allowedLocalPorts: [5432],
      readConfig: undefined,
      writeConfig: undefined,
      binShell: process.execPath,
    })
    expect(wrapped).toContain(
      '(allow network-outbound (remote ip "localhost:*"))',
    )
  })
})

describe('Windows srt-win allowedLocalPorts', () => {
  const fakeSrtWin = { exe: 'C:\\srt-win.exe', prependArgs: ['--srt-win'] }

  test('passes sorted deduplicated --allow-local-port flags and sets no_proxy', () => {
    const { argv } = wrapCommandWithSandboxWindows({
      command: 'echo hi',
      httpProxyPort: 60080,
      socksProxyPort: 60080,
      allowedLocalPorts: [5432, 3000, 5432, 1, 0],
      srtWin: fakeSrtWin,
    })
    const portFlags: string[] = []
    for (let i = 0; i < argv.length - 1; i++) {
      if (argv[i] === '--allow-local-port') portFlags.push(argv[i + 1]!)
    }
    expect(portFlags).toEqual(['3000', '5432'])
    expect(argv).toContain(`no_proxy=${WINDOWS_LOOPBACK_NO_PROXY}`)
  })

  test('does not set no_proxy or --allow-local-port when allowedLocalPorts is empty', () => {
    const { argv } = wrapCommandWithSandboxWindows({
      command: 'echo hi',
      httpProxyPort: 60080,
      socksProxyPort: 60080,
      allowedLocalPorts: [],
      srtWin: fakeSrtWin,
    })
    expect(argv).not.toContain('--allow-local-port')
    expect(argv.some(a => a.startsWith('no_proxy='))).toBe(false)
  })

  test('parseWindowsSandboxError parses port_broker_unavailable', () => {
    const err = parseWindowsSandboxError(
      '{"code":"port_broker_unavailable","message":"service not running"}\n',
    )
    expect(err?.code).toBe('port_broker_unavailable')
    expect(err?.message).toBe('service not running')
  })
})
