# Cómo se usa Ámbar

[English](GUIDE.md) | **Español**

Para quien mira las alertas de una organización y para quien cuida Ámbar. Empieza donde termina la [instalación](INSTALL.es.md). Cada página explica lo que muestra, así que esta guía va de qué hacer con ellas y en qué orden.

- [Comprueba que funciona](#comprueba-que-funciona)
- [Cada mañana](#cada-mañana)
- [Investigar algo](#investigar-algo)
- [Trabajar un caso](#trabajar-un-caso)
- [Tener menos alertas](#tener-menos-alertas)
- [Buscar algo propio](#buscar-algo-propio)
- [Decir qué importa](#decir-qué-importa)
- [Avisar a otros](#avisar-a-otros)
- [Las personas que lo usan](#las-personas-que-lo-usan)
- [Cuidar Ámbar](#cuidar-ámbar)
- [Cuando algo no es como esperas](#cuando-algo-no-es-como-esperas)

## Comprueba que funciona

Que una máquina envíe todavía no quiere decir que esté vigilada. Así que provoca una alerta. Desde otro equipo de tu red, pídele a una máquina Linux que envíe su log de autenticación diez usuarios que no tiene. Tarda un minuto y no pide ninguna contraseña, así que sirve igual con un servidor que solo acepta llaves:

```bash
for n in 1 2 3 4 5 6 7 8 9 10; do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "nadie$n@web-01"; sleep 6
done
```

En PowerShell, en Windows:

```powershell
1..10 | ForEach-Object { ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "nadie$_@web-01"; sleep 6 }
```

Cada uno termina en `Permission denied`, como debe ser. La pausa está porque los servidores más nuevos rechazan por un rato a quien va más rápido, y uno con fail2ban te rechaza al quinto: prueba con otro, o detenlo durante ese minuto.

Entonces hay una alerta en **Alertas**, *Muchos usuarios probados por SSH desde una dirección*, con la dirección de tu equipo. Si había que avisar a alguien, ya le llegó. Ciérrala como **Verdadero positivo**, con una nota que diga que fuiste tú.

Si no llegó nada, mira en **Hosts** cuándo envió algo cada máquina por última vez. La [última parte](#cuando-algo-no-es-como-esperas) de esta guía sigue desde ahí.

## Cada mañana

![El Resumen](screenshots/guide/overview-es.png)

**Resumen** dice qué hay que mirar, con lo peor primero. Abre una alerta y léela de arriba abajo. Dice:

- **Qué pasó**: quién, dónde, desde qué dirección y cuándo.
- **Por qué se disparó**: lo que busca la regla, junto a lo que dice el evento.
- **Guía de respuesta**: pasos para averiguar si importa, y qué hacer si es así. Están escritos con IA a partir de la regla y nadie los ha revisado. Son un comienzo, no una respuesta.

![Una alerta](screenshots/guide/alert-es.png)

Después decide:

| | Cuándo |
| --- | --- |
| **Reconocer** | La estás mirando. Los demás ven que alguien la tiene |
| **Verdadero positivo** | Fue un ataque, o alguien hizo lo que no se debe hacer |
| **Falso positivo** | No pasó: la regla tomó una cosa por otra |
| **Benigna** | Pasó, y aquí es normal: un administrador, un escáner propio |

Las tres últimas dicen qué es. Elige una en cuanto lo sepas: se guarda al reconocer la alerta, al cerrarla, o con **Guardar** mientras sigues trabajando. Escribe en la nota cómo lo sabes. Dentro de tres meses alguien verá la misma alerta, y puede que seas tú.

Pulsa **Cerrar alerta** cuando no quede nada por hacer. Si fue un ataque, todavía no: elige **Verdadero positivo** y [abre un caso](#trabajar-un-caso), que la misma página te ofrece. Lo que se cierra ya no cuenta en **Riesgo**, ni como en curso en el **Resumen**, y al cerrar el caso se cierran sus alertas.

Cuando lo mismo sigue pasando no hay una alerta por cada vez: la primera las cuenta, mientras no pasen más de quince minutos entre una y la siguiente. Después de un silencio más largo, o si ya se cerró, hay una nueva.

Algunas cosas se encuentran tarde: una laptop que estaba apagada envía lo que tenía, o una lista de amenazas que traes hoy tiene una dirección del mes pasado. Esa alerta está con las de hoy, que es cuando se encontró, y dice cuándo pasó.

## Investigar algo

![Eventos](screenshots/guide/events-es.png)

**Eventos** tiene todo lo que llegó, también lo que ninguna regla busca. La caja acepta palabras, y campos con su valor:

| | Encuentra |
| --- | --- |
| `failed password` | los eventos que dicen las dos palabras |
| `"Failed password"` | ese texto, tal cual |
| `user:root and outcome:failure` | lo que root no pudo hacer |
| `host:(web-01 or web-02) not user:backup*` | los de dos máquinas, menos los usuarios que empiezan así |
| `ip:203.0.113.0/24` | lo que vino de una red |
| `destination.ip:203.0.113.0/24` | lo que fue hacia ella |
| `process.name:*` | lo que tiene ese campo |

A un lado están los valores que más se repiten. Toca **+** para quedarte con uno y **−** para dejarlo fuera: con dos o tres, lo que queda es lo raro. Una búsqueda se puede guardar, o llevar como archivo para una hoja de cálculo.

**Riesgo** empieza por el otro lado. Suma lo que dicen las alertas abiertas de cada equipo, cada usuario y cada dirección, así que lo que aparece en varias alertas pequeñas queda antes que lo que hizo ruido una vez.

Los eventos más viejos que lo que se guarda están en el archivo, si hay uno. Cuando una búsqueda pide uno de esos días, la página lo dice y ofrece traerlo de vuelta.

**Una máquina que no envía.** Si hay que revisar una que no está conectada, copia sus logs y suéltalos en **Ingesta**, varios a la vez y también los comprimidos. Los registros de eventos de Windows van tal cual, en `.evtx`, y también la tabla que exporta Microsoft 365. Ámbar reconoce cuál es cada uno, los pasa por las mismas reglas, y al final lleva a sus alertas y a sus eventos. Ahí mismo dice de dónde sacarlos. Los envía del más viejo al más nuevo. Si después aparece uno anterior, o uno que ya subiste creció, súbelo también: lo que ya está no se guarda dos veces, y a nadie le llegan avisos de lo que es viejo.

## Trabajar un caso

![Un caso](screenshots/guide/case-es.png)

Cuando algo es más que una alerta, abre un caso con ella: **Abrir un caso**, en la alerta, o en la lista con varias elegidas. El caso tiene un responsable, y su página guarda en orden lo que hizo cada uno.

1. **Encárgate.** Un caso sin responsable no es de nadie.
2. **Trae lo que va con él.** El caso muestra alertas abiertas que pasaron cerca, con el mismo equipo, usuario o dirección, y busca otras por un nombre.
3. **Escribe las tareas**, o tómalas de las guías de sus reglas. Cada una dice quién la hizo y cuándo.
4. **Pide una acción** si otro programa la puede hacer, como bloquear una dirección. No se hace nada hasta que alguien la apruebe, y se puede exigir que no sea la misma persona. Las prepara un administrador en **Acciones**.
5. **Ciérralo**: cómo terminó, qué pasó y qué se hizo. También cierra sus alertas. Si alguien hizo algo en él mientras escribías, sigue abierto y te enseña qué fue.

Si quien instaló Ámbar [dijo con cuál](SECURITY.md#summaries-that-an-ai-writes), **Pedir un resumen** hace que una IA escriba en pocas frases lo que pasó, para quien tiene que enterarse y no es especialista. Antes la página muestra todo lo que se va a enviar, con una etiqueta en el lugar de cada nombre. Lee lo que vuelve antes de mandárselo a alguien: una IA puede equivocarse.

Su informe está hecho para imprimirlo, o guardarlo como PDF. **Descargar la evidencia** se lleva en un archivo los eventos de sus alertas, hasta cien de cada una; los demás están en **Eventos**, mientras se guarden. El informe tiene su SHA-256, para que meses después se pueda ver que nadie cambió el archivo.

## Tener menos alertas

Una regla que siempre se equivoca enseña a no mirar. La página **Excepciones** dice qué reglas se repiten más y cuántas de sus alertas no eran nada. Para cada una, de menos a más:

1. **Una excepción** para lo que aquí es normal: este escáner, esta cuenta, este programa. Tiene un motivo y un final, porque lo normal cambia. Antes de guardarla dice cuántas de las últimas alertas habría dejado fuera. Si son casi todas, es demasiado amplia. De una alerta de más de cien eventos Ámbar guarda cien, así que dice aparte si esos coinciden.
2. **Otro nivel** para la regla, cuando lo que encuentra es cierto pero aquí no importa tanto.
3. **Desactivar la regla**, cuando busca algo que esta organización no tiene.

Los eventos se guardan y se cuentan como siempre, se deje fuera lo que se deje.

## Buscar algo propio

**Reglas** tiene las de [SigmaHQ](https://github.com/SigmaHQ/sigma) y las de Ámbar, unas tres mil. El **Resumen** dice cuántas no tienen hoy nada que mirar, y su enlace dice qué hay que conectar para ellas.

Para escribir una, empieza por un evento: ábrelo y elige **Nueva regla con este evento**. El editor dice qué está mal mientras escribes, y prueba la regla con los eventos de los últimos días. Una regla nueva está apagada. Actívala cuando lo que encuentra sea lo que querías.

Una regla también se puede pasar por lo que está guardado, hasta 400 días atrás. Así se sabe si algo que aprendes hoy ya pasó aquí antes.

Las **Listas de amenazas** son direcciones, nombres y archivos que otros vieron en ataques. Ámbar no trae ninguna: tú traes las que te den confianza. Lo nuevo de una lista también se busca en lo que ya estaba guardado. La página de una lista dice qué entradas suyas encuentra más: si hay demasiadas alertas, mira ahí primero si hay algo que tú mismo usas.

## Decir qué importa

Una alerta del servidor que lo tiene todo no es como la de una impresora. **Riesgo** tiene el **Inventario**: importa la lista de máquinas y personas que ya tienes en una hoja de cálculo, con cuánto importa cada una y quién responde por ella. Cuenta en los puntos de riesgo, y la alerta dice a quién llamar.

## Avisar a otros

En **Notificaciones** cada destino tiene sus reglas: desde qué nivel, a qué horas y si recibe un resumen cada día o cada semana. Empieza por el nivel *alto* y por un solo destino que alguien lea, y envíale una prueba para ver que llega. Lo que espera porque un servicio no contestó sale después, tarde lo que tarde. Si Ámbar se detiene justo mientras envía un mensaje, ese puede llegar dos veces.

**Informes** tiene el resumen de cada semana, para quien no abre Ámbar: qué pasó, cómo terminó, cuánto tardó y qué está esperando. Está hecho para imprimirlo.

## Las personas que lo usan

| Rol | Qué puede hacer |
| --- | --- |
| **Solo lectura** | Ver todo lo que ven los analistas |
| **Analista** | Decidir sobre alertas, casos, reglas y excepciones, y sacar eventos |
| **Administrador** | Todo lo demás: cuentas, hosts, conectores, notificaciones y el registro de auditoría |

Dale una cuenta a cada persona: el registro de auditoría dice quién hizo cada cosa, y eso solo sirve si fue esa persona. Dos administradores son mejor que uno. El segundo factor lo activa cada uno en su cuenta, y se le puede exigir a todos con `REQUIRE_SECOND_FACTOR`.

En **Tu cuenta** cada persona agrega también sus llaves de acceso (*passkeys*), para entrar con la huella, la cara o el PIN del dispositivo sin escribir nada. Nadie puede pedir una con una página que solo se parece a Ámbar, así que es la mejor manera de entrar. La misma página dice dónde está abierta la cuenta, y cierra lo que alguien olvidó en otra computadora. Una organización con Google Workspace o Microsoft 365 también puede dejar que su gente entre con esas cuentas: [SECURITY.md](SECURITY.md#signing-in-with-google-or-microsoft), en inglés, dice cómo.

La página **Seguridad** tiene ese registro y dice si alguien lo cambió con acceso a la base de datos. Si algún día lo dice, hay también una alerta crítica, y en [SECURITY.md](SECURITY.md#audit-log) está lo que hay que hacer.

Un programa que le pregunta algo a Ámbar, o que cambia algo, tiene una clave. Cada persona crea las de sus programas en **Tu cuenta**: para qué es, si solo lee y por cuántos días. La clave se muestra una vez. Nunca hace más que su dueño, el registro de auditoría la nombra y caduca sola. Un programa que solo envía logs tiene en cambio un token, desde **Hosts**. La [referencia de la API](api/README.md), en inglés, dice cómo usarlos.

## Cuidar Ámbar

**Estado** dice primero si funciona. Si algo necesita a alguien, dice qué es y qué hacer. Casi todo lo que dice ahí también da una alerta, como mucho una hora después, así que no hace falta ir a mirar cada día. Dos cosas no: un conector que no puede leer, que la da solo cuando lleva un día sin traer nada, y las alertas que la base de datos no recibe, que llegan cuando las recibe.

| Cada cuánto | Qué |
| --- | --- |
| Cada semana | Mira los hosts que dejaron de enviar y las reglas que más se repiten |
| Cada mes | Comprueba que las excepciones que vencen siguen haciendo falta, y que las cuentas son de gente que sigue aquí |
| Cada versión | Lee sus [notas](releases), en inglés, y después `sudo git pull` y `sudo ./deploy/ambar apply`. Saca una copia antes de cambiar la base de datos |
| Cada año | Trae de vuelta una [copia](INSTALL.es.md#copias) en otra máquina, como si esta se hubiera quemado. Ámbar lo hace cada noche con una parte; tú, con todo y mirando el reloj |

## Cuando algo no es como esperas

**Un host no envía nada.** En **Hosts**, mira cuándo se supo de él por última vez. Si es nunca, **Ver los pasos** enseña otra vez cómo instalarlo, con otra clave, y el servicio `ambar-fluent-bit` de esa máquina dice en su propio log qué falla: la dirección, el certificado o el token. Si dejó de enviar, puede estar apagado, o alguien lo detuvo, y eso conviene saberlo.

**Un host envía, y le falta un log.** **Hosts** dice cuál: se eligió al agregarlo y nunca ha llegado una línea. Casi siempre está en otra carpeta, o su servidor no lo escribe hasta que se lo piden, como Caddy y Traefik. Abre el host, que dice en qué archivo de esa máquina se cambia la ruta. Un servidor web que corre en un contenedor tiene que dejar su log en una carpeta de la máquina.

**Todas las visitas de un sitio vienen de la misma dirección.** Es la de lo que está delante, como Cloudflare u otro proxy, y así ninguna regla distingue a quien ataca de quien visita. Dile al servidor web en quién confiar, y anotará a quien visita: `set_real_ip_from` con `real_ip_header` en nginx, `mod_remoteip` en Apache, `trusted_proxies` junto con `trusted_proxies_strict` en Caddy, `forwardedHeaders.trustedIPs` en Traefik. Ahí van solo las direcciones de ese proxy. Un servidor que confía en cualquiera, como Traefik con `insecure`, anota la dirección que escriba quien ataca, y Caddy sin `trusted_proxies_strict` también. En Apache deja `HostnameLookups` en `Off`, que es como viene: con `On` anota el nombre que da el DNS inverso de cada dirección, y ese nombre lo elige el dueño de la dirección, que puede poner otra dirección.

**Traefik escribe su log como texto.** Es lo que hace cuando nadie eligió. En ese texto, una parte de lo que alguien dice de sí mismo va tal como llegó, así que Ámbar lee las peticiones que se hicieron, pero solo el JSON de Traefik dice con certeza quién las hizo. El panel del host tiene las líneas que van en su configuración: `format: json`.

**Un firewall o un switch no envía nada.** Ábrelo en **Hosts** y mira **Ver los pasos**. Dicen si la recepción de syslog está encendida, qué hay que escribir en el equipo y si llega algo desde una dirección que no es de ninguno. Muchas veces es el mismo, que envía desde otra de las suyas, y ahí mismo se cambia.

**Parte de lo que envía no se puede leer.** Ninguna regla mira esas líneas y ninguna búsqueda las encuentra. **Hosts** las cuenta, y el número resalta cuando hay alguna de hoy. Abre el host para ver por qué, y las primeras y las últimas tal como llegaron. Muchas veces son la salida de un programa que escribe sus errores en varias líneas, o un log cuyo formato cambió con una actualización. Una sola línea que está casi bien merece una mirada: puede que alguien quisiera que no se leyera.

**Envía, y no hay alertas.** Puede que no haya pasado nada. En **ATT&CK**, mira si las reglas tienen algo que mirar de esa máquina: un Windows sin Sysmon cuenta mucho menos, y un controlador de dominio puede no decir quién prueba contraseñas hasta que alguien se lo pide, que es el último paso de **Agregar un host**. Después [provoca una](#comprueba-que-funciona).

**Hay demasiadas alertas.** Es lo normal la primera semana. Empieza por **Excepciones**: unas pocas reglas hacen casi todo el ruido. Si tu sitio tiene un buscador, una de ellas es *SQL Injection Strings In URI*: alguien buscó *how to order by phone*, y en inglés esas son palabras de SQL. Haz una excepción para esa regla con el `url.path` del buscador.

**Las horas están mal.** Una máquina con otra zona horaria lo dice en su log, o no lo dice. Una alerta avisa cuando llegan eventos que dicen otra hora, y de cuánto es la diferencia.

**Una alerta de Microsoft 365 llega tarde.** Microsoft entrega sus registros un rato después de que pasan: en el laboratorio, un día, hasta ocho horas y media. La alerta dice cuándo pasó cada cosa.

**Un nombre tiene algo como `‹U+202E›`.** Es un carácter que no se ve, o que da la vuelta a las letras que le siguen, y Ámbar lo escribe para que sepas que está ahí. Un nombre no lo tiene por casualidad: alguien quería que pareciera otro.

**Una máquina ya no está.** Ábrela en **Hosts** y elige **Dar de baja**. Su clave deja de servir, sale de la lista y nadie recibe un aviso porque no envía. Lo que envió se queda, con sus alertas. Después el panel dice qué borrar en ella, para cuando la máquina sigue en otras manos. Si vuelve, agrégala otra vez con el mismo nombre.

**Alguien no puede entrar.** Un administrador le da otra contraseña para la primera vez, en **Cuentas**. Si es el único administrador, `sudo ./deploy/ambar accounts temporary-password <usuario>` lo hace desde la máquina.

**Dice que algo dejó a Ámbar sin responder.** Pasó un minuto en una sola línea de un log y no hizo nada más. Volvió a arrancar solo y ya no lee esa línea. No se perdió nada: quienes envían guardaron lo demás. Después de tres del mismo log en una hora, no lee nada de ese log hasta que la hora termine. Lo que se escriba ahí mientras tanto espera y entra después, así que se ve tarde. Puede ser solo una falla de Ámbar, o alguien que escribe en ese log y lo quería, así que mira qué llegó de ese host en esos minutos. Después avísanos [en privado](SECURITY.md#reporting-a-vulnerability) (en inglés), para que la próxima versión la lea.

**Dice que el disco se va a llenar.** Guarda los eventos menos días (`EVENT_RETENTION_DAYS`) y dale a lo que sale una carpeta en otro disco (`EVENT_ARCHIVE_DIR`): ahí ocupa la décima parte, y puede volver.
