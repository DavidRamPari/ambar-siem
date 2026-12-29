# Instalar Ámbar en una organización

[English](INSTALL.md) | **Español**

Un solo comando pone Ámbar en una máquina Linux, con HTTPS desde el primer minuto y con secretos que nadie más tiene. Hace unas pocas preguntas y termina con un enlace para crear tu cuenta.

Para verlo antes, [la demo](https://davidrampari.github.io/ambar-siem/) corre en el navegador y no necesita nada. Para probarlo en una laptop o cambiar su código, mira [Inicio rápido](../README.es.md#inicio-rápido).

## Qué necesita

- **Una máquina Linux siempre encendida,** física o virtual, con 2 núcleos, 4 GB de memoria y un SSD. Alcanza para cien máquinas que envíen sus logs. Para más, mira [qué máquina pedir](CAPACITY.md#what-machine-to-ask-for).
- **Disco para los eventos.** Treinta y cinco máquinas escriben unos 10 GB al mes, así que 90 días de ellas son 30 GB ([CAPACITY.md](CAPACITY.md)).
- **Otro lugar para las copias:** otro disco o una carpeta de la red, con la décima parte de eso ([Copias](#copias)).
- **Docker Engine con su complemento compose,** de [su página oficial](https://docs.docker.com/engine/install/), y `git`.
- **Salida a GitHub, Docker Hub y npm** el día que lo instalas, y cada día que traes una versión nueva. Los demás días no les pide nada ([A dónde sale](#a-dónde-sale)).
- **Los puertos 443 y 80,** a los que tienen que llegar los equipos que abren el panel y las máquinas que envían sus logs. No se abre nada más, salvo el 514 si pides [recibir lo de un firewall](#el-firewall-y-lo-que-no-puede-tener-nada-instalado).
- **Un nombre,** como `siem.empresa.lan`, en el DNS de la red. Una dirección también sirve, pero el día que cambie hay que decirle la nueva a cada máquina.
- **La hora correcta.** Lo que Ámbar dice de cuándo pasó algo vale lo que vale su reloj, así que la máquina tiene que usar NTP, y también las que envían logs.

## Instalarlo

```bash
sudo git clone --branch stable https://github.com/DavidRamPari/ambar-siem.git /opt/ambar
cd /opt/ambar
sudo ./deploy/ambar install
```

La rama `stable` tiene las versiones publicadas, una detrás de otra. Lo que GitHub muestra primero es `main`, donde se escribe la siguiente.

Este instalador es nuevo: la versión 0.4 es la primera que lo tiene. Se probó desde cero hasta la primera alerta, pero no con las imágenes de Docker Hub ni con un certificado de Let's Encrypt ([S43-13](decisions/S43.md), en inglés). Si algo no es como dice esta página, [cuéntanoslo](https://github.com/DavidRamPari/ambar-siem/issues).

Habla en español si la máquina está en español. Si quieres el otro idioma, `AMBAR_LANGUAGE` dice cuál:

```bash
sudo AMBAR_LANGUAGE=es ./deploy/ambar install
```

Las preguntas:

1. **¿Con qué se va a abrir?** El nombre, o la dirección de la máquina. Mejor un nombre: después puede pasar a otra máquina, y las [llaves de acceso](SECURITY.md#passkeys) solo funcionan con uno.
2. **¿Se llega a ella desde Internet?** Solo lo pregunta con un nombre que podría ser público, para saber quién firma su certificado ([Su certificado](#su-certificado)).
3. **¿Cuántos días de eventos se guardan?** Los más viejos salen solos. Sin un límite, un día se llena el disco.
4. **¿A dónde va la copia de cada noche?** Una carpeta de esta máquina, mejor si es de otro disco o de la red ([Copias](#copias)).

Si otro programa de la máquina usa el puerto 443, pregunta también por otro puerto.

La primera vez tarda unos minutos, porque construye Ámbar en tu máquina. Después muestra un enlace:

```text
Crea tu cuenta en este enlace. Sirve una vez, y solo lo tienes tú:

  https://siem.empresa.lan/setup#code=…
```

Ábrelo enseguida y elige un usuario y una contraseña. Hasta que alguien lo haga, quien tenga ese enlace puede quedarse con la instalación. Si lo pierdes, `sudo ./deploy/ambar check` lo muestra otra vez.

También se puede decir todo en la misma línea, y entonces no pregunta nada. `./deploy/ambar help` tiene todas las opciones:

```bash
sudo ./deploy/ambar install --host siem.empresa.lan --days 180 --copies /mnt/nas/ambar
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

Cuando se renueve, pon los nuevos en `deploy/certificate/certificate.pem` y `deploy/certificate/key.pem`, y ejecuta `sudo ./deploy/ambar apply`. La página **Estado** lo dice unas tres semanas antes de que venza, y también una alerta: desde ese día ningún host envía.

## El primer día

El panel dice lo que falta:

1. **Conectar una máquina.** Eliges qué envía, y Ámbar te da la configuración de [Fluent Bit](https://fluentbit.io/) lista para usar. La máquina donde está Ámbar debería ser una de ellas. [El firewall](#el-firewall-y-lo-que-no-puede-tener-nada-instalado) se conecta de otra manera.
2. **Elegir dónde avisarte** de las alertas: correo, Slack, Teams, Telegram o un programa tuyo.
3. **Activar el segundo factor** de tu cuenta, y después agregar una llave de acceso.
4. **Darle una cuenta a cada persona.** Dos administradores son mejor que uno, para el día en que uno pierda la contraseña.

`sudo ./deploy/ambar check` dice si todo funciona, también su certificado. Pregunta desde la propia máquina, así que no ve el DNS ni un firewall en el camino: abre Ámbar también desde otro equipo. La página **Estado** dice qué llega, qué se pierde y cuánto espacio queda.

Qué hacer con Ámbar desde entonces, cada mañana y cuando pasa algo, está en [GUIDE.es.md](GUIDE.es.md).

## El firewall, y lo que no puede tener nada instalado

En un firewall, un switch o un NAS no se puede instalar Fluent Bit, pero casi todos saben enviar sus registros por syslog. Ámbar los recibe con un programa aparte, que está apagado hasta que lo pides:

```bash
sudo ./deploy/ambar syslog on
```

Abre el puerto 514 de esta máquina, por TCP y por UDP. Si otro programa lo usa, `syslog on --port 1514`. Después, en **Hosts**, con **Agregar un host** y **Firewall u otro**, dices qué es, cómo llamarlo y desde qué dirección envía, y el panel te da lo que hay que escribir en él. En un FortiGate son ocho líneas de su consola, y en un MikroTik cinco. De esos dos lee los mensajes y tiene reglas para ellos; lo de otros equipos se guarda y se puede buscar.

- **Solo recibe de los equipos que agregaste.** Lo que llega desde otra dirección se descarta. El panel la muestra mientras esperas los primeros mensajes de uno, porque muchas veces es el mismo equipo, que envía desde otra de las suyas.
- **Una dirección es un equipo.** Todo lo que llega desde ella queda con el nombre que le pusiste, diga lo que diga el mensaje. Una máquina que reenvía lo de otras necesita el recolector con [su propia configuración](../packages/collector/collector.example.yml) (en inglés).
- **No va cifrado.** Quien pueda escuchar la red entre el equipo y esta máquina lee lo que envía. Por UDP, además, cualquiera de esa red puede enviar un mensaje con la dirección de otro. Usa TCP cuando el equipo lo tenga (un MikroTik envía por UDP) y, si puedes, una red en la que solo entren quienes administran. Con TLS también se puede, con el recolector configurado a mano ([SECURITY.md](SECURITY.md#syslog-collector), en inglés).
- **Si el servidor se detiene,** el recolector guarda en su disco lo que sigue llegando, hasta 1 GB, y lo entrega cuando vuelve. Pasado eso, se va primero lo más antiguo del equipo que más ha mandado. Si es él quien se detiene, la página **Estado** lo dice, y a los ocho minutos sale una alerta.
- **Con su dirección IPv4.** Docker esconde desde qué dirección IPv6 llega un mensaje. Si corre sin `root`, puede esconder también las IPv4, y [su documentación](https://docs.docker.com/engine/security/rootless/troubleshoot/) dice cómo cambiarlo (en inglés).

`sudo ./deploy/ambar syslog off` lo apaga y cierra el puerto. Lo que los equipos enviaron se queda.

## Cuidarlo

**Cambiar algo.** Los ajustes están en `deploy/.env`. Ahí se puede agregar cualquier variable de [`.env.example`](../.env.example), y `sudo ./deploy/ambar apply` los pone en marcha:

| Variable | Qué hace |
| --- | --- |
| `EVENT_RETENTION_DAYS` | cuántos días de eventos se guardan |
| `BACKUP_DIR`, `BACKUP_TIME`, `BACKUP_KEEP_DAYS` | dónde van las copias, a qué hora de esta máquina, y cuántos días se quedan |
| `EVENT_ARCHIVE_DIR` | una carpeta de esta máquina para los días que salen, como archivos comprimidos que pueden volver. El usuario 1000 tiene que poder escribir en ella |
| `REQUIRE_SECOND_FACTOR` | `administrators` o `everybody`: qué cuentas tienen que tener uno |
| `METRICS_TOKEN` | deja que Prometheus lea cómo está Ámbar ([SECURITY.md](SECURITY.md#whether-it-works), en inglés) |
| `AI_URL`, `AI_MODEL`, `AI_KEY` | con qué IA se escribe el resumen de un caso, cuando alguien lo pide. Sin ellas no hay ninguna ([SECURITY.md](SECURITY.md#summaries-that-an-ai-writes), en inglés) |
| `AMBAR_HOST` | otro nombre. Las máquinas que envían logs siguen con el anterior hasta que las agregues otra vez |

**Una versión nueva.** Primero se construye, y lo que estaba en marcha se detiene solo unos segundos. Quienes envían logs los guardan mientras tanto. Cuando cambia la base de datos toma antes una copia, y sin una buena no sigue:

```bash
cd /opt/ambar
sudo git pull
sudo ./deploy/ambar apply
```

Si lo instalaste antes de la 0.4.3, esa carpeta sigue a `main`. Una sola vez, en lugar de `sudo git pull`, haz `sudo git fetch` y `sudo git checkout stable`.

**Volver a la versión de antes.** Cuando la nueva cambió la base de datos, la de antes no puede leerla, así que la copia que se tomó entonces vuelve con ella:

```bash
sudo git reflog                     # dice qué commit era
sudo git checkout <el commit de antes>
ls /var/backups/ambar/copies        # por fecha y hora, en UTC; o donde diga BACKUP_DIR
sudo ./deploy/ambar restore --copy <esa copia> --replace
```

Di cuál es con `--copy`: las de las noches siguientes son de la versión nueva, y la de antes no puede leerlas. Lo que llegó después de la copia se pierde. Cuando la versión nueva no cambió la base de datos, basta con `sudo ./deploy/ambar apply` después del `git checkout`.

**Nadie puede entrar.** Desde el servidor, una contraseña temporal para una cuenta, o quitarle el segundo factor:

```bash
sudo ./deploy/ambar accounts list
sudo ./deploy/ambar accounts temporary-password ana.torres
sudo ./deploy/ambar accounts second-factor-off ana.torres
```

**Detenerlo y arrancarlo.** `sudo ./deploy/ambar compose stop` y `sudo ./deploy/ambar compose start`. Cuando la máquina se reinicia, Ámbar arranca solo.

## Copias

Cada noche, a las 03:00, Ámbar toma una copia de todo lo que tiene su base de datos, de sus ajustes y de sus certificados: los eventos, las alertas, los casos, las cuentas, las reglas. Después la trae de vuelta a una base de datos aparte, que luego se borra, y cuenta cada tabla. Una copia que nadie ha traído de vuelta es solo una esperanza.

- **Ocupa poco.** Un día de eventos se escribe una vez, y las copias lo comparten. Así, una noche cuesta un día de eventos y uno o dos minutos, tenga lo que tenga el historial, y todas las copias juntas ocupan la décima parte de la base.
- **Cada noche trae de vuelta** todo menos los eventos, los días de eventos que son nuevos y uno de los otros, distinto cada noche. El resto de los archivos se compara con su SHA-256. Lo hace en el disco de la base de datos, y solo con lo que cabe: después de una versión que escribe otra vez todos los días, algunos esperan a las noches siguientes.
- **Dice cómo le fue.** La página **Estado** tiene la última buena. Cuando una no es buena, o no hay ninguna desde hace día y medio, dice por qué, y una hora después sale una alerta, que va a donde van las demás.
- **Se quedan 14 días,** una de cada día. La última buena no se va nunca.
- **El archivo va aparte.** Con `EVENT_ARCHIVE_DIR`, los días de eventos que salieron de la base de datos están en esa carpeta y no en las copias. Cópiala también: una base de datos que vuelve sin ella no deja salir ningún otro día hasta que esté.

**Ponlas en otro lugar.** La carpeta que viene sola, `/var/backups/ambar`, es de la misma máquina, y con un disco que se rompe se van las dos. `BACKUP_DIR` puede ser otro disco o una carpeta de la red que esta máquina tenga montada. Cuando no está montada, la copia lo dice, en vez de escribir en la carpeta vacía que queda. Si ese disco se rompió y pusiste otro, escribe en `BACKUP_DIR` una carpeta con otro nombre y las copias empiezan de nuevo ahí. Para llevarlas más lejos, copia esa carpeta con lo que usas para lo demás: sus archivos no cambian una vez escritos.

**Tienen todos los secretos.** Quien puede leer la carpeta tiene los eventos, los hashes de las contraseñas y las llaves de lo que está cifrado. Quien puede escribir en ella elige qué se trae de vuelta. Déjasela a `root`, y cifra lo que salga de tu red.

**Tomar una ahora:** `sudo ./deploy/ambar backup`.

### Traer una de vuelta

En una máquina nueva, con Docker y la carpeta de las copias a mano:

```bash
sudo git clone --branch stable https://github.com/DavidRamPari/ambar-siem.git /opt/ambar
cd /opt/ambar
sudo ./deploy/ambar restore /mnt/nas/ambar
```

Si había un archivo de eventos, pon antes su carpeta en su sitio. La lista de países tampoco está en las copias, y hay que [traerla otra vez](SECURITY.md#the-inventory-and-the-countries) (en inglés). Todo lo demás queda como estaba esa noche: las mismas cuentas, los mismos ajustes y la misma autoridad, así que las máquinas que envían logs no se enteran, si el nombre de antes lleva a la máquina nueva. Desde entonces las copias van a esa carpeta. Lo que alguien revocó o desactivó después de esa noche vuelve a funcionar, así que mira **Cuentas** y **Seguridad** cuando esté de vuelta.

En la máquina donde está Ámbar, `sudo ./deploy/ambar restore` pone la última copia en el lugar de todo lo que hay ahora, y pregunta antes. `--copy 20261224T080000Z` trae otra, por el nombre de su carpeta en `copies/`. Los ajustes que había quedan en `deploy/.env.before-restore`.

Cada diez millones de eventos tardan unos minutos. Sin Ámbar, los archivos son de `pg_dump`, y los puede leer el `pg_restore` de PostgreSQL 16.

## Qué queda abierto

Solo escucha el proxy: el 443, y el 80 para llevar a la dirección correcta a quien la escribe sin `https://`. Con `syslog on` escucha también el recolector, en el 514, y solo a las direcciones que alguien agregó. La base de datos está en una red propia, de la que no sale nada y a la que nadie llega desde afuera.

Docker abre sus puertos antes de que se lean las reglas de `ufw`, así que `ufw deny 443` no hace nada aquí. Para elegir quién llega al panel, usa el firewall de tu red, o la [cadena `DOCKER-USER`](https://docs.docker.com/engine/network/packet-filtering-firewalls/) de la máquina.

Quien puede ejecutar Docker en la máquina puede leerlo todo, igual que quien tiene la contraseña de `root`.

## A dónde sale

Ámbar no le pregunta a nadie si hay una versión nueva, no le cuenta a nadie cómo se usa, y el panel solo le pregunta a su propio servidor. Esto es todo lo que busca fuera de tu red, para un firewall que tenga que saberlo:

| A dónde | Cuándo |
| --- | --- |
| `github.com` | traes el código, la primera vez y con cada versión nueva |
| `registry-1.docker.io` y a donde lo manda Docker Hub desde ahí, y `registry.npmjs.org` | se construye: con `install`, con `restore` en otra máquina y con el primer `apply` de una versión nueva, que no siguen sin ellos. Cambiar un ajuste, `syslog on` y `syslog off` no le preguntan a nadie. `apply --rebuild` lo construye otra vez sobre lo que Docker Hub tenga ese día |
| Let's Encrypt | solo con `--certificate public` |
| el servidor OCSP que nombra tu certificado | solo con `--certificate files`, cuando nombra uno: el proxy le pregunta si el certificado sigue siendo válido, y sigue funcionando si no puede |
| `login.microsoftonline.com` y `manage.office.com` | solo con un conector de Microsoft 365 |
| `hooks.slack.com`, `powerplatform.com` o `logic.azure.com` para Teams, `api.telegram.org`, tu servidor de correo o la dirección de tu webhook | solo con ese tipo de destino en **Notificaciones** |
| la dirección de un programa tuyo | solo cuando una persona aprueba una acción |
| el servicio de `AI_URL` | solo si lo configuras, y solo cuando alguien pide el [resumen de un caso](SECURITY.md#summaries-that-an-ai-writes) |
| `accounts.google.com` y `googleapis.com`, `login.microsoftonline.com`, o el proveedor que tengas | solo si la gente entra con él |
| `download.db-ip.com` | solo cuando ejecutas `countries:update` |

## Cuando algo no funciona

Empieza por `sudo ./deploy/ambar check`. Dice qué está mal, y dónde mirar.

| Lo que ves | Lo que es |
| --- | --- |
| No se pudo construir | La máquina tiene que llegar a `registry-1.docker.io` y a `registry.npmjs.org`. Cuando llegue, `sudo ./deploy/ambar apply` |
| El navegador no confía en el certificado | [Su certificado](#su-certificado) |
| Una página vacía, o un error del certificado, con otro nombre | Solo responde al nombre que le diste. Cambia `AMBAR_HOST` y ejecuta `apply` |
| El enlace dice que su código no es el correcto | Copia otra vez el enlace entero, de `sudo ./deploy/ambar check` |
| La copia no es buena | `sudo ./deploy/ambar compose logs backup` tiene el motivo. Los más comunes son un disco que no está montado y uno que está lleno |
| Una máquina no aparece | En esa máquina, `sudo curl --cacert /var/lib/fluent-bit/ambar/ambar-ca.crt https://siem.empresa.lan/api/health` tiene que responder `ok`, sin `--cacert` cuando no fue la instalación quien firmó el certificado. Si responde, mira el log de Fluent Bit |
| No llega nada de un firewall | En **Hosts**, abre el equipo y mira los pasos: dicen si la recepción está encendida, y desde qué otra dirección llega algo. Si no llega nada, hay otro firewall en el camino, o el equipo no tiene por dónde salir a esta máquina |
| Eventos con otra hora | El reloj o la zona horaria de esa máquina. La página Estado dice cuál es |

Para lo demás, `sudo ./deploy/ambar compose logs server` y [un issue](https://github.com/DavidRamPari/ambar-siem/issues). Lee lo que pegas antes de enviarlo: el log puede tener nombres y direcciones de tu red. Un problema de seguridad va [en privado](SECURITY.md#reporting-a-vulnerability).

## Quitarlo

Empieza por las máquinas, mientras el panel todavía está para ayudarte. En **Hosts**, elige **Dar de baja** en cada una: ahí mismo dice qué borrar en ella, o qué escribir en el firewall para que deje de enviar. Después, en el servidor:

```bash
cd /opt/ambar
sudo ./deploy/ambar compose down                          # lo quita, y deja los datos
sudo ./deploy/ambar compose down --volumes --rmi local    # quita también los datos, para siempre
sudo docker volume ls --filter label=com.docker.compose.project=ambar    # lo que queda de él: nada
```

La última nombra un volumen solo si un ajuste llevó a una carpeta lo que guardaba después de creado, y `sudo docker volume rm` con ese nombre lo quita.

Queda lo que está fuera de Docker, con todos los secretos: la carpeta de Ámbar, la de las copias y, si los pediste, la de los días archivados. `deploy/.env` dice dónde están las dos últimas (`BACKUP_DIR` y `EVENT_ARCHIVE_DIR`), así que míralo antes de que se vaya. Bórralas cuando estés seguro:

```bash
sudo rm -r /opt/ambar /var/backups/ambar
```

Docker también guarda lo que bajó y lo que fue dejando al armarlo, unos 2 GB, sin nada tuyo dentro. Si en esa máquina no hay nada más con Docker, `sudo docker system prune --all` lo quita. Si lo hay, mira antes: esa orden también se lleva los contenedores, las imágenes y las redes de lo que esté detenido.

Si el certificado lo firmó la propia instalación, quita de los equipos que abrían el panel la autoridad que les agregaste, que se llama «Caddy Local Authority»: nadie va a renovarla ni a cuidar su llave.
