import { describe, expect, test } from 'bun:test'
import fs from 'node:fs'
import net from 'node:net'
import { NetworkConfigSchema } from '../../src/sandbox/sandbox-config.js'
import {
  buildSandboxCommand,
  createLinuxLocalPortBridges,
} from '../../src/sandbox/linux-sandbox-utils.js'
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

describe('Linux bidirectional localPortBridges', () => {
  test('selects forward for occupied host ports and reverse for free host ports, piping both directions cleanly', async () => {
    // 1. Start a host TCP server to occupy one port (e.g. Postgres/Elastic)
    const hostSrv = net.createServer(sock => sock.end('HOST_DB_BANNER'))
    await new Promise<void>((resolve, reject) => {
      hostSrv.once('error', reject)
      hostSrv.listen(0, '127.0.0.1', () => resolve())
    })
    const hostPort = (hostSrv.address() as net.AddressInfo).port

    // 2. Reserve then immediately release a second ephemeral port so it is free on the host (e.g. Vite)
    const probeSrv = net.createServer()
    await new Promise<void>((resolve, reject) => {
      probeSrv.once('error', reject)
      probeSrv.listen(0, '127.0.0.1', () => resolve())
    })
    const freePort = (probeSrv.address() as net.AddressInfo).port
    await new Promise<void>(resolve => probeSrv.close(() => resolve()))

    const handle = await createLinuxLocalPortBridges([hostPort, freePort])
    let simReverseUnixSrv: net.Server | undefined
    try {
      const fwd = handle.bridges.find(b => b.port === hostPort)
      const rev = handle.bridges.find(b => b.port === freePort)
      expect(fwd?.direction).toBe('forward')
      expect(rev?.direction).toBe('reverse')
      expect(rev?.socketDir && fs.existsSync(rev.socketDir)).toBe(true)

      // Forward bridge: connecting to fwd.socketPath reaches hostSrv
      const fwdData = await new Promise<string>((resolve, reject) => {
        const s = net.connect(fwd!.socketPath)
        let d = ''
        s.on('data', chunk => (d += chunk.toString('utf8')))
        s.on('end', () => resolve(d))
        s.on('error', reject)
      })
      expect(fwdData).toBe('HOST_DB_BANNER')

      // Reverse bridge: simulate in-sandbox socat listening on rev.socketPath
      simReverseUnixSrv = net.createServer(sock => sock.end('SANDBOX_VITE_OK'))
      await new Promise<void>((resolve, reject) => {
        simReverseUnixSrv!.once('error', reject)
        simReverseUnixSrv!.listen(rev!.socketPath, () => resolve())
      })
      // Host browser connects to 127.0.0.1:<freePort> -> reaches simReverseUnixSrv
      const revData = await new Promise<string>((resolve, reject) => {
        const s = net.connect({ host: '127.0.0.1', port: freePort })
        let d = ''
        s.on('data', chunk => (d += chunk.toString('utf8')))
        s.on('end', () => resolve(d))
        s.on('error', reject)
      })
      expect(revData).toBe('SANDBOX_VITE_OK')
    } finally {
      if (simReverseUnixSrv) {
        await new Promise<void>(resolve =>
          simReverseUnixSrv!.close(() => resolve()),
        )
      }
      const revDir = handle.bridges.find(b => b.port === freePort)?.socketDir
      handle.close()
      if (revDir) {
        expect(fs.existsSync(revDir)).toBe(false)
      }
      await new Promise<void>(resolve => hostSrv.close(() => resolve()))
    }
  })

  test('buildSandboxCommand emits TCP-LISTEN for forward bridges and UNIX-LISTEN for reverse bridges', () => {
    const cmd = buildSandboxCommand(
      '/tmp/http.sock',
      '/tmp/socks.sock',
      'echo hi',
      undefined,
      '/bin/bash',
      'socat',
      [
        { port: 5432, socketPath: '/tmp/fwd-5432.sock', direction: 'forward' },
        {
          port: 5173,
          socketPath: '/tmp/rev-5173/rev.sock',
          direction: 'reverse',
          socketDir: '/tmp/rev-5173',
        },
      ],
    )
    // Forward bridge binds TCP 5432 inside bwrap -> host Unix socket
    expect(cmd).toContain('TCP6-LISTEN:5432')
    expect(cmd).toContain('UNIX-CONNECT:/tmp/fwd-5432.sock')
    // Reverse bridge binds Unix socket inside bwrap -> sandbox TCP 127.0.0.1:5173 (leaves TCP 5173 free!)
    expect(cmd).toContain(
      'UNIX-LISTEN:/tmp/rev-5173/rev.sock,fork,reuseaddr,mode=600 TCP:127.0.0.1:5173',
    )
    expect(cmd).not.toContain('TCP6-LISTEN:5173')
    expect(cmd).not.toContain('TCP4-LISTEN:5173')
    // Wait loop checks 3 TCP relays (http + socks + 5432 forward) and [ -S /tmp/rev-5173/rev.sock ]
    expect(cmd).toContain('[ "$_srt_up" -lt 3 ]')
    expect(cmd).toContain('[ -S /tmp/rev-5173/rev.sock ]')
  })
})
