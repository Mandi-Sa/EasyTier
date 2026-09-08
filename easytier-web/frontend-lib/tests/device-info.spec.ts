import { describe, expect, it } from 'vitest'
import { buildDeviceInfo } from '../src/modules/utils'

function device(client_url: string) {
  return {
    client_url,
    info: {
      hostname: 'Segfault-ND1',
      running_network_instances: [],
      report_time: '',
      easytier_version: '2.6.4',
      machine_id: {},
    },
  }
}

describe('buildDeviceInfo public IP', () => {
  it('shows the host of a forwarded IPv4 websocket client URL', () => {
    expect(buildDeviceInfo(device('ws://203.0.113.5/?proxy=127.0.0.1%3A8922')).public_ip)
      .toBe('203.0.113.5')
  })

  it('shows the host of a forwarded IPv6 websocket client URL', () => {
    expect(buildDeviceInfo(device('ws://[240e:382:1888::1]/?proxy=127.0.0.1%3A8922')).public_ip)
      .toBe('240e:382:1888::1')
  })
})
