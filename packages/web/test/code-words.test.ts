/** Which words of a playbook are set as code: `src/features/alerts/playbook/code-words.ts`. */
import { describe, expect, it } from 'vitest';
import { splitCodeWords } from '../src/features/alerts/playbook/code-words';

const code = (text: string) =>
  splitCodeWords(text)
    .filter((piece) => piece.code)
    .map((piece) => piece.text);

describe('the code in a playbook', () => {
  it('finds field names, files and identifiers', () => {
    expect(code('Anote la source.ip, cada host.name y la process.command_line.')).toEqual([
      'source.ip',
      'host.name',
      'process.command_line',
    ]);
    expect(code('Revise si w3wp.exe lanzó cmd.exe o powershell.exe.')).toEqual([
      'w3wp.exe',
      'cmd.exe',
      'powershell.exe',
    ]);
    expect(code('Busque cambios en authorized_keys, cron o systemd.')).toEqual(['authorized_keys']);
  });

  it('finds paths and registry keys, without the full stop that ends the sentence', () => {
    expect(code('Revise /etc/sudoers, /etc/sudoers.d y /tmp.')).toEqual([
      '/etc/sudoers',
      '/etc/sudoers.d',
      '/tmp',
    ]);
    expect(code('Mire en %TEMP%, %APPDATA%\\Microsoft y C:\\Users\\Public.')).toEqual([
      '%TEMP%',
      '%APPDATA%\\Microsoft',
      'C:\\Users\\Public',
    ]);
    expect(code('Está en C:\\Program Files (x86)\\Vendor\\app.exe (firmado).')).toEqual([
      'C:\\Program Files (x86)\\Vendor\\app.exe',
    ]);
    expect(code('Exporte HKLM\\SYSTEM\\CurrentControlSet\\Services: ahí queda.')).toEqual([
      'HKLM\\SYSTEM\\CurrentControlSet\\Services',
    ]);
  });

  it('leaves alone the words that only look like code', () => {
    for (const text of [
      'Una shell interactiva y/o un túnel, entre 15 minutos antes y después.',
      'Es adivinación de contraseñas (T1110.001) que terminó en una cuenta válida.',
      'Actualice Node.js y OpenSSH 9.8 antes de reabrir el acceso.',
      'The account logged in. Then it left.',
    ]) {
      expect(code(text), text).toEqual([]);
    }
  });

  it('never loses or changes a character', () => {
    for (const text of [
      '',
      'source.ip',
      'Revise C:\\ y %SystemRoot%\\system32\\cmd.exe… después, /var/log/auth.log; y ya.',
      '<img src=x onerror=alert(1)> en /tmp/a_b.sh',
    ]) {
      expect(
        splitCodeWords(text)
          .map((piece) => piece.text)
          .join(''),
      ).toBe(text);
    }
  });
});
