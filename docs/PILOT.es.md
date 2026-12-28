# Dos semanas con Ámbar en tu red

[English](PILOT.md) | **Español**

Para quien cuida las máquinas de una organización pequeña y quiere saber si Ámbar le sirve. Se pone al lado de lo que ya tienes, lee los registros y avisa. Ninguna organización lo ha usado todavía, así que quien lo pruebe va a encontrar cosas que nadie ha visto, y [contarlas](#qué-nos-sirve-saber) es la mejor forma de ayudar.

## Antes de empezar

**Qué ve.** Quién entra a cada máquina y desde dónde, qué programas se abren y con qué órdenes, qué falla, y lo que anotan tu servidor web y tu firewall. De un Windows, también el texto de los scripts de PowerShell que se ejecutan. De Microsoft 365, si lo conectas, lo que tiene su registro de auditoría: quién hizo qué, con el asunto de un correo y el nombre de un archivo cuando el registro los trae. No ve lo que hay dentro de ningún otro archivo ni el texto de un correo, ni la contraseña que alguien escribe al entrar. La que se escribe donde no va sí queda: dentro de una orden o de un script, porque se anotan enteros, y en el lugar del usuario, porque Linux y Windows anotan el nombre que no pudo entrar.

**Qué sale de tu red.** Nada que no pidas. Ámbar no llama a nadie por su cuenta, ni para contar quién lo usa ni para buscar versiones nuevas. Sale lo que tú configures:

- los avisos, a donde digas. Llevan títulos y nombres de máquinas, y no las líneas de los registros;
- el resumen de un caso escrito por una IA, que viene apagado;
- aquello a lo que lo conectes: Microsoft 365, el proveedor con el que entran las personas, o un programa que hace lo que una persona aprobó. En [A dónde sale](INSTALL.es.md#a-dónde-sale) están todos.

El día que lo instalas, su máquina descarga lo que hace falta de Docker Hub y de npm. Les vuelve a preguntar cuando traes una versión nueva.

**Qué cambia.** Nada por sí solo. No bloquea ni borra. Solo le pide algo a otro equipo, como bloquear una dirección en el firewall, si tú agregas esa acción y una persona la aprueba cada vez.

Quien cambia una máquina eres tú, con los comandos que te da el panel. Un Linux recibe un programa, Fluent Bit, y un servicio propio que arranca con la máquina. Un Windows recibe lo mismo, y se le pide que anote más en sus propios registros: inicios de sesión, cuentas, programas y scripts. Un firewall recibe una dirección a la que mandar su registro. Cuando sacas una, el panel te da también los comandos para eso, y dice qué se queda.

**A quién avisarle.** Los registros dicen quién trabajó, cuándo y con qué, y en casi cualquier país eso son datos personales. Pide permiso por escrito a quien dirige, cuéntales a las personas que usan esas máquinas, y deja acordado quién va a ver el panel y cuándo se borra todo.

**Qué hace falta.** Una máquina Linux con 2 núcleos, 4 GB de memoria y 40 GB libres, que puede ser virtual, y permiso de administrador en las que vas a conectar. Para empezar bastan cinco a diez: el servidor al que se llega desde Internet, el controlador de dominio si lo hay, el firewall y dos o tres computadoras de personas.

**Una idea antes de todo eso.** Con [Ámbar en tu propia computadora](../README.es.md#inicio-rápido), suelta en **Ingesta** los logs que tengas permiso de leer, de un servidor Linux, de un Windows o de una web, y mira qué encuentra. En esa máquina no se instala ni se cambia nada.

## Las dos semanas

| Día | Qué | Cuánto |
| --- | --- | --- |
| 1 | [Instalarlo](INSTALL.es.md), crear tu cuenta con su segundo factor, conectar dos o tres máquinas y [provocar una alerta](GUIDE.es.md#comprueba-que-funciona) | 2 o 3 horas |
| 2 a 4 | Conectar el resto. Lo que salta y ahí es normal, como una copia de cada noche o un programa de contabilidad, pasa a ser una [excepción](GUIDE.es.md#tener-menos-alertas) con su motivo | Hasta una hora al día |
| 5 a 13 | Cada mañana, [lo que pasó ayer](GUIDE.es.md#cada-mañana) | Hasta media hora |
| Uno de esos días | [Un ensayo](#un-ensayo) | Una hora |
| 14 | El [informe](GUIDE.es.md#avisar-a-otros) de la semana, y decidir si se queda | Una hora |

Un día que no puedas mirar no pasa nada. Las alertas esperan.

## Un ensayo

Ver una alerta de verdad por primera vez el día de un ataque es tarde. Avísale a quien dirige, y haz en una máquina tuya lo que haría alguien que acaba de entrar:

1. Desde otro equipo, prueba diez usuarios que no existen, como en [Comprueba que funciona](GUIDE.es.md#comprueba-que-funciona), y después entra con tu cuenta.
2. Ya dentro, crea una cuenta nueva y ponla en el grupo de los administradores. En Linux, `sudo useradd prueba9` y `sudo usermod -aG sudo prueba9`; en Red Hat y su familia el grupo es `wheel`.

En menos de un minuto Ámbar lo dice con varias alertas. Atiéndelas como si no supieras que fuiste tú: [abre un caso](GUIDE.es.md#trabajar-un-caso), junta en él lo que va junto, quita la cuenta, escribe lo que hiciste, ciérralo e imprime su informe. Lo que buscaste y no encontraste es lo que más nos sirve.

## Qué nos sirve saber

Con lo que quieras contar basta, y [un formulario](https://github.com/DavidRamPari/ambar-siem/issues/new?template=tried_it.yml) hace estas preguntas:

- Cuánto tardaste en instalarlo, y dónde te trabaste.
- Cuántas alertas hubo al día en la segunda semana, y cuántas valían la pena.
- Cuántos minutos te tomó cada mañana.
- Qué no entendiste, y qué esperabas que viera y no vio.
- Si lo dejarías puesto, y por qué.

Lo que escribas ahí lo puede leer cualquiera. No pongas nombres de personas ni de tu organización, ni direcciones de tu red. Una falla de seguridad va [en privado](https://github.com/DavidRamPari/ambar-siem/security/policy).

## Irte sin dejar nada

Si no te sirvió, [Quitarlo](INSTALL.es.md#quitarlo) dice qué borrar en cada máquina y en el servidor, en el orden que conviene.
