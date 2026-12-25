# Instalar Ámbar en una organización

[English](INSTALL.md) | **Español**

Un solo comando pone Ámbar en una máquina Linux, con HTTPS desde el primer minuto y con secretos que nadie más tiene. Hace tres preguntas y termina con un enlace para crear tu cuenta.

Para verlo antes, [la demo](https://davidrampari.github.io/ambar-siem/) corre en el navegador y no necesita nada. Para probarlo en una laptop o cambiar su código, mira [Inicio rápido](../README.es.md#inicio-rápido).

## Qué necesita

- **Una máquina Linux siempre encendida,** física o virtual, con 2 núcleos, 4 GB de memoria y un SSD.
- **Disco para los eventos.** Treinta y cinco máquinas escriben unos 10 GB al mes, así que 90 días de ellas son 30 GB ([CAPACITY.md](CAPACITY.md)).
- **Docker Engine con su complemento compose,** de [su página oficial](https://docs.docker.com/engine/install/), y `git`.
- **Los puertos 443 y 80,** a los que tienen que llegar los equipos que abren el panel y las máquinas que envían sus logs. No se abre nada más.
- **Un nombre,** como `siem.empresa.lan`, en el DNS de la red. Una dirección también sirve, pero el día que cambie hay que decirle la nueva a cada máquina.
- **La hora correcta.** Lo que Ámbar dice de cuándo pasó algo vale lo que vale su reloj, así que la máquina tiene que usar NTP, y también las que envían logs.

## Instalarlo

```bash
sudo git clone https://github.com/DavidRamPari/ambar-siem.git /opt/ambar
cd /opt/ambar
sudo ./deploy/ambar install
```

Habla en español si la máquina está en español. Si no, con `AMBAR_LANGUAGE=es`:

```bash
sudo AMBAR_LANGUAGE=es ./deploy/ambar install
```

Las preguntas:

1. **¿Con qué se va a abrir?** El nombre, o la dirección de la máquina.
2. **¿Se llega a ella desde Internet?** Solo lo pregunta con un nombre que podría ser público, para saber quién firma su certificado ([Su certificado](#su-certificado)).
3. **¿Cuántos días de eventos se guardan?** Los más viejos salen solos. Sin un límite, un día se llena el disco.

La primera vez tarda unos minutos, porque construye Ámbar en tu máquina. Después muestra un enlace:

```text
Crea tu cuenta en este enlace. Sirve una vez, y solo lo tienes tú:

  https://siem.empresa.lan/setup#code=…
```

Ábrelo enseguida y elige un usuario y una contraseña. Hasta que alguien lo haga, quien tenga ese enlace puede quedarse con la instalación. Si lo pierdes, `sudo ./deploy/ambar check` lo muestra otra vez.

También se puede decir todo en la misma línea, y entonces no pregunta nada. `./deploy/ambar help` tiene todas las opciones:

```bash
sudo ./deploy/ambar install --host siem.empresa.lan --days 180
```

## Su certificado

El panel solo funciona con HTTPS, y alguien tiene que firmar su certificado:

| `--certificate` | Quién lo firma | Cuándo |
| --- | --- | --- |
| `own-authority` | la propia instalación. Es lo que hay si no se dice nada | un nombre o una dirección de tu red |
| `files` | tu organización, o quien te lo vendió | tienes el certificado y su llave |
| `public` | Let's Encrypt, sin costo, y se renueva solo | se llega al nombre desde Internet, por los puertos 80 y 443 de la máquina. Un SIEM pocas veces tiene que estar ahí |

### Firmado por la instalación

El navegador dice que no conoce a quien firmó el certificado, y tiene razón. Antes de seguir, compara el SHA-256 que muestra de la autoridad con el que dijo el instalador.

Para que deje de preguntar, agrega `deploy/authority/ca.crt` a las autoridades en las que confía el equipo:

- **Windows,** como administrador: `certutil -addstore -f Root ca.crt`. Para todo un dominio, una directiva de grupo: Entidades de certificación raíz de confianza.
- **macOS:** `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt`
- **Firefox en Linux:** Ajustes, Privacidad y seguridad, Ver certificados, Autoridades, Importar.

Hazlo solo en los equipos de quienes abren el panel. Quien le sacara al servidor la llave privada de esa autoridad podría hacerse pasar por cualquier sitio ante ellos. A las máquinas que envían logs no les hace falta: cada una recibe el certificado con su configuración, y lo usa para esa conexión y nada más.

### Firmado por tu organización

```bash
sudo ./deploy/ambar install --host siem.empresa.lan \
  --certificate-file siem.crt --key-file siem.key --authority-file ca-empresa.crt
```

El certificado va con los intermedios detrás, en PEM, y la llave sin contraseña. `--authority-file` es quien lo firmó, y solo hace falta cuando tus servidores Linux y Windows no lo conocen.

Cuando se renueve, pon los nuevos en `deploy/certificate/certificate.pem` y `deploy/certificate/key.pem`, y ejecuta `sudo ./deploy/ambar apply`.

## El primer día

El panel dice lo que falta:

1. **Conectar una máquina.** Eliges qué envía, y Ámbar te da la configuración de [Fluent Bit](https://fluentbit.io/) lista para usar. La máquina donde está Ámbar debería ser una de ellas.
2. **Elegir dónde avisarte** de las alertas: correo, Slack, Teams, Telegram o un programa tuyo.
3. **Activar el segundo factor** de tu cuenta.
4. **Darle una cuenta a cada persona.** Dos administradores son mejor que uno, para el día en que uno pierda la contraseña.

`sudo ./deploy/ambar check` dice si todo funciona, como lo vería quien lo abre desde otro equipo. La página **Estado** dice qué llega, qué se pierde y cuánto espacio queda.

## Cuidarlo

**Cambiar algo.** Los ajustes están en `deploy/.env`. Ahí se puede agregar cualquier variable de [`.env.example`](../.env.example), y `sudo ./deploy/ambar apply` los pone en marcha:

| Variable | Qué hace |
| --- | --- |
| `EVENT_RETENTION_DAYS` | cuántos días de eventos se guardan |
| `EVENT_ARCHIVE_DIR` | una carpeta de esta máquina para los días que salen, como archivos comprimidos que pueden volver. El usuario 1000 tiene que poder escribir en ella |
| `REQUIRE_SECOND_FACTOR` | `administrators` o `everybody`: qué cuentas tienen que tener uno |
| `METRICS_TOKEN` | deja que Prometheus lea cómo está Ámbar ([SECURITY.md](SECURITY.md#whether-it-works), en inglés) |
| `AMBAR_HOST` | otro nombre. Las máquinas que envían logs siguen con el anterior hasta que las agregues otra vez |

**Una versión nueva.** Primero se construye, y lo que estaba en marcha se detiene solo unos segundos. Quienes envían logs los guardan mientras tanto:

```bash
cd /opt/ambar
sudo git pull
sudo ./deploy/ambar apply
```

**Una copia, antes de una versión nueva y cada cierto tiempo.** Son tres cosas: la base de datos, la autoridad que firma el certificado, que conocen todas las máquinas que envían logs, y `deploy/.env`, sin el que no se puede leer lo que está cifrado en la base. Las tres tienen secretos, así que guárdalas donde no llegue nadie más, y en otra máquina:

```bash
sudo ./deploy/ambar compose exec -T postgres pg_dump -U ambar -Fc ambar > ambar.dump
sudo ./deploy/ambar compose exec -T proxy tar -C /data -c caddy > ambar-certificates.tar
sudo cp deploy/.env ambar.env
```

**Traer una copia a otra máquina,** que tiene Ámbar en `/opt/ambar` y donde no se ha instalado. Las máquinas que envían logs no se enteran, si el nombre de antes lleva a esta:

```bash
sudo cp ambar.env deploy/.env
sudo ./deploy/ambar compose run --rm --no-deps -T proxy tar -C /data -x < ambar-certificates.tar
sudo ./deploy/ambar compose up --detach --wait postgres
sudo ./deploy/ambar compose exec -T postgres pg_restore -U ambar -d ambar --clean --if-exists --exit-on-error < ambar.dump
sudo ./deploy/ambar apply
```

**Nadie puede entrar.** Desde el servidor, una contraseña temporal para una cuenta, o quitarle el segundo factor:

```bash
sudo ./deploy/ambar accounts list
sudo ./deploy/ambar accounts temporary-password ana.torres
sudo ./deploy/ambar accounts second-factor-off ana.torres
```

**Detenerlo y arrancarlo.** `sudo ./deploy/ambar compose stop` y `sudo ./deploy/ambar compose start`. Cuando la máquina se reinicia, Ámbar arranca solo.

**Quitarlo.** `sudo ./deploy/ambar compose down` lo quita y deja los datos. Con `--volumes` después de `down` se van también los datos, para siempre.

## Qué queda abierto

Solo escucha el proxy: el 443, y el 80 para llevar a la dirección correcta a quien la escribe sin `https://`. La base de datos está en una red propia, de la que no sale nada y a la que nadie llega desde afuera.

Docker abre sus puertos antes de que se lean las reglas de `ufw`, así que `ufw deny 443` no hace nada aquí. Para elegir quién llega al panel, usa el firewall de tu red, o la [cadena `DOCKER-USER`](https://docs.docker.com/engine/network/packet-filtering-firewalls/) de la máquina.

Quien puede ejecutar Docker en la máquina puede leerlo todo, igual que quien tiene la contraseña de `root`.

## Cuando algo no funciona

Empieza por `sudo ./deploy/ambar check`. Dice qué está mal, y dónde mirar.

| Lo que ves | Lo que es |
| --- | --- |
| No se pudo construir | La máquina tiene que llegar a `registry-1.docker.io` y a `registry.npmjs.org`. Cuando llegue, `sudo ./deploy/ambar apply` |
| El navegador no confía en el certificado | [Su certificado](#su-certificado) |
| Una página vacía, o un error del certificado, con otro nombre | Solo responde al nombre que le diste. Cambia `AMBAR_HOST` y ejecuta `apply` |
| El enlace dice que su código no es el correcto | Copia otra vez el enlace entero, de `sudo ./deploy/ambar check` |
| Una máquina no aparece | En esa máquina, `curl --cacert /var/lib/fluent-bit/centinela/centinela-ca.crt https://siem.empresa.lan/api/health` tiene que responder `ok`. Si responde, mira el log de Fluent Bit |
| Eventos con otra hora | El reloj o la zona horaria de esa máquina. La página Estado dice cuál es |

Para lo demás, `sudo ./deploy/ambar compose logs server` y [un issue](https://github.com/DavidRamPari/ambar-siem/issues). Lee lo que pegas antes de enviarlo: el log puede tener nombres y direcciones de tu red. Un problema de seguridad va [en privado](SECURITY.md#reporting-a-vulnerability).
