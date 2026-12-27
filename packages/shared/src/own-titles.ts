/**
 * The titles in Spanish of what is Ámbar's own (S54): its rules and its monitors. A rule has one
 * title, in English, and with it people look for it on the Internet; nobody looks for these there.
 * The titles of the rules of SigmaHQ stay as their authors wrote them. A test keeps this list the
 * same as the rules and the monitors that there are.
 */
import type { PlaybookLanguage } from './playbook.js';

const IN_SPANISH: Readonly<Record<string, string>> = {
  // rules/centinela
  '5ab518e4-b4bf-44a2-9874-a8e86a590287': 'Inicio de sesión fallido por SSH',
  '5a38afe9-6011-4196-adb3-a12029a56d4b': 'Inicio de sesión correcto por SSH',
  '4a7d6f0e-3c1b-4b8e-9d52-7e0f6c2a91b4': 'Conexión por SSH de un usuario que no existe',
  'd82f46bc-faa1-4ac6-812b-624423374741': 'Contraseña de sudo incorrecta',
  'b7b1255e-2d9d-4c62-ae0f-b373fd8a9212': 'Intento de usar sudo sin permiso',
  '00628cb9-34ac-4c3e-9bf0-decb6f84701f': 'Cuenta agregada a un grupo con privilegios',
  '8d3f3d97-2797-45e9-b373-2dc2048a4c73': 'Cuenta local creada',
  'd42d48bf-6fcc-4bbd-8708-46cefd678806': 'Rol de administrador dado en Microsoft 365',
  'b85495f6-716e-43cd-99d9-20bd36aeea75':
    'Correo de Microsoft 365 reenviado fuera de la organización',
  '205f5be8-62bc-42ad-9f09-c0cf08d96798': 'Segundo factor de Microsoft 365 desactivado o quitado',
  '26fb768e-e289-4897-a052-6270830cbbd1': 'Inicio de sesión fallido en Microsoft 365',
  'c03a665c-c149-45e0-8269-5e81996ff83f':
    'Inicio de sesión en Microsoft 365 con una cuenta o contraseña equivocada',
  '34659748-f598-4738-9862-0bd73b044dab': 'Inicio de sesión correcto en Microsoft 365',
  '27c6a65f-e0ef-46cb-b373-3a694f3ad3ba': 'Conexión a una dirección de una lista de amenazas',
  'b2f6bd1f-c672-4e77-9c14-1913aa53faa2': 'Consulta de un nombre de una lista de amenazas',
  '1db70bba-ee30-4bf5-9cf0-7ebb81f4ef60': 'Archivo de una lista de amenazas',
  'ed67e6da-84e4-456d-b91f-3b1c13fd9164':
    'Inicio de sesión desde una dirección de una lista de amenazas',
  '8e9fef2b-c4a4-4ce5-845f-d43072dc03b4': 'Solicitud web respondida con 404',
  'e47acabd-e3aa-4924-9bf4-c2ef2f1f5850':
    'Archivo escrito por una herramienta de descarga de Windows',
  '503d7fdc-03d9-4353-b376-f3d700b4286a':
    'Conexión a una dirección externa desde una herramienta de descarga de Windows',
  '58fd30c6-5fe8-4c52-b1ff-c2d99975e2f2': 'Registro de seguridad de Windows borrado',
  'd4dd5e83-c976-4d0a-a00f-bb930a2e7ca3': 'Cuenta agregada al grupo local de administradores',
  'da414dd8-77d0-402d-b325-e125cd9ff3cb': 'Inicio de sesión fallido en Windows',
  '31676788-6f81-4455-ad83-54ecaf558023': 'Inicio de sesión correcto en Windows',
  '3b1df552-018b-4638-b09a-22ab9ea166e4': 'Inicio de sesión fallido en el propio equipo de Windows',
  'bb7a287f-9e20-4801-bbe3-5b6bfd29550c': 'Inicio de sesión fallido en Windows desde otro equipo',
  'd77df773-98aa-4e3d-8e70-3eef33198b29':
    'Inicio de sesión fallido en el dominio de Windows (Kerberos)',
  'c46565b5-8847-40ef-be40-9b2182f5344a':
    'Inicio de sesión correcto en el dominio de Windows (Kerberos)',
  '7319e9c6-51aa-4b0e-8b88-ff38bc528b7f':
    'Inicio de sesión fallido en el dominio de Windows (NTLM)',
  // rules/correlation
  'cb90ae8a-dbb1-486d-8bee-b125b86ba27b':
    'Muchos inicios de sesión fallidos en una cuenta de Microsoft 365',
  'ba1535f7-4cdb-4396-bb99-9b063583f1a0':
    'Entrada en Microsoft 365 después de muchos fallos de la cuenta',
  '06a4aac5-22dd-438a-9703-dc4a75ef9259':
    'Muchas cuentas de Microsoft 365 probadas desde una dirección',
  '5433ea22-e63b-4e9f-8543-10d546176f23': 'Cuenta nueva agregada a un grupo con privilegios',
  '6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f': 'Fuerza bruta por SSH desde una dirección',
  '1751f556-a4e2-493f-a475-ead6e0163909': 'Entrada por SSH después de una fuerza bruta',
  '51acc743-fd6b-4807-b520-903760961efb': 'Muchos usuarios probados por SSH desde una dirección',
  'c2e85b17-90d4-4f6a-8b3e-15d7a4c60f29': 'Entrada por SSH después de probar muchos usuarios',
  '63558a21-d346-4bf6-9f99-5ea7bc5fb1b8': 'Escaneo web desde una dirección',
  '7fcb564b-6713-4021-8c07-7ae4de506a95': 'Fuerza bruta en Windows desde una dirección',
  '9b3f6a52-7d1e-4c08-a4f7-2e6d90b1c835': 'Muchas cuentas de Windows probadas desde una dirección',
  'ad4c728a-fb90-42cc-9952-b5f877114721':
    'Muchas cuentas de Windows probadas, sin saber desde qué dirección',
  '797f4576-7a02-437a-aece-007457bcba8c': 'Entrada en Windows después de una fuerza bruta',
  '5de94235-dad6-4a5f-af4f-b99a4628c0e0': 'Fuerza bruta por Kerberos contra una cuenta',
  '80887b71-8022-4b4f-8203-a3ea29da4ec9':
    'Entrada en el dominio de Windows después de una fuerza bruta por Kerberos',
  // The monitors (ARCHITECTURE §7.1)
  'centinela-archive-stuck': 'El archivo de eventos no funciona',
  'centinela-host-silent': 'Un host dejó de enviar eventos',
  'centinela-notices-stuck': 'Las notificaciones no están saliendo',
  'centinela-records-changed': 'Alguien cambió el registro de auditoría de Ámbar',
  'centinela-disk-full': 'Ámbar ya no recibe eventos, porque su disco está lleno',
  'centinela-token-spent': 'Un token trajo todos los eventos que puede en un día',
  'centinela-disk-low': 'El disco de Ámbar está por llenarse',
  'centinela-ingest-busy': 'Llegan más eventos de los que Ámbar puede recibir',
  'centinela-lines-unread': 'No se puede leer la mayoría de lo que envía un host',
  'centinela-host-late': 'Los eventos de un host dicen otra hora',
  'centinela-copies-failing': 'No hay una copia buena del último día',
  'centinela-certificate-ending': 'El certificado de Ámbar está por vencer',
  'centinela-connectors-failing': 'Un conector no puede leer',
};

/** The ids of what has a title in Spanish, for the test that keeps them all here. */
export const TITLED_IN_SPANISH: readonly string[] = Object.keys(IN_SPANISH);

/** The title of a rule or a monitor for whoever reads in a language. */
export function titleIn(
  language: PlaybookLanguage,
  { ruleId, title }: { ruleId: string; title: string },
): string {
  const key = ruleId.toLowerCase();
  // The id is a text of an event of somebody: `constructor` has no title here.
  return language === 'es' && Object.hasOwn(IN_SPANISH, key) ? (IN_SPANISH[key] ?? title) : title;
}

/** Small letters without their accents: whoever looks for something does not always write them. */
const folded = (text: string): string => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

/** Whether the title that a rule has in Spanish has a text in it, for whoever looks for it. */
export function hasInSpanishTitle(ruleId: string, text: string): boolean {
  const title = titleIn('es', { ruleId, title: '' });
  return title !== '' && folded(title).includes(folded(text));
}
