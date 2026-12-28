/** What somebody writes for the address of a device that sends syslog (S65). */
import { describe, expect, it } from 'vitest';
import { deviceAddressSchema } from '../src/devices.js';

const read = (text: string) => deviceAddressSchema.safeParse(text);

describe('the address of a device', () => {
  it.each([
    ['10.20.0.1', '10.20.0.1'],
    [' 10.20.0.1 ', '10.20.0.1'],
    ['2001:db8::7', '2001:db8::7'],
    // The IPv6 way of writing an IPv4 address is that address: the collector hears it from there.
    ['::ffff:10.20.0.1', '10.20.0.1'],
    ['::FFFF:10.20.0.1', '10.20.0.1'],
    ['::ffff:a14:1', '10.20.0.1'],
    ['::FFFF:0A14:0001', '10.20.0.1'],
    ['0:0:0:0:0:ffff:a14:1', '10.20.0.1'],
    ['0000:0000:0000:0000:0000:ffff:0a14:0001', '10.20.0.1'],
    ['0::ffff:c0a8:fe', '192.168.0.254'],
    // One that only looks like it is what it says.
    ['::fffe:a14:1', '::fffe:a14:1'],
    ['::ffff:0:a14:1', '::ffff:0:a14:1'],
    ['::ffff:a14:1:2', '::ffff:a14:1:2'],
    ['64:ff9b::a14:1', '64:ff9b::a14:1'],
    ['::a14:1', '::a14:1'],
  ])('reads %s as %s', (text, address) => {
    expect(read(text)).toMatchObject({ success: true, data: address });
  });

  it.each([
    'fw.example',
    '10.20.0.0/24',
    '10.20.0.256',
    '1::2::3',
    '1:2:3:4:5:6:7:8:9',
    'fe80::1%eth0',
    // Of nobody, of everybody and of many at once, also when they are written as IPv6.
    '0.0.0.0',
    '::ffff:0:0',
    '::ffff:ffff:ffff',
    '::ffff:e000:1',
    '::',
    'ff02::1',
  ])('refuses %s', (text) => {
    expect(read(text).success).toBe(false);
  });
});
