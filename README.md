# Detección y respuesta ante fuerza bruta SSH con Wazuh

Laboratorio de Blue Team: una máquina **Kali Linux** lanza un ataque de fuerza bruta por SSH con **Hydra** contra un **Ubuntu** monitorizado por **Wazuh**. Se analiza la detección en el dashboard, se configura **Active Response** para bloquear automáticamente al atacante con `iptables` y, por último, se aplica **hardening de SSH** (autenticación solo por clave pública) para eliminar el vector de ataque.

> ⚠️ Laboratorio aislado en red local con fines educativos. Todas las máquinas y credenciales son de prueba.

---

## Índice
1. [Arquitectura](#1-arquitectura)
2. [Entorno](#2-entorno)
3. [Fase 1: Ataque y detección](#3-fase-1-ataque-y-detección)
4. [Fase 2: Respuesta automática (Active Response)](#4-fase-2-respuesta-automática-active-response)
5. [Fase 3: Hardening de SSH](#5-fase-3-hardening-de-ssh)
6. [Mapeo MITRE ATT&CK](#6-mapeo-mitre-attck)
7. [Problemas encontrados](#7-problemas-encontrados)
8. [Conclusiones y mejoras](#8-conclusiones-y-mejoras)

---

## 1. Arquitectura

```mermaid
flowchart LR
    K["Kali Linux<br/>Atacante<br/>192.168.1.132"] -- "Hydra · SSH :22" --> V["Ubuntu 24.04<br/>Víctima · Agente Wazuh 001<br/>192.168.1.146"]
    V -- "Eventos sshd (journald)" --> M["Wazuh Manager + Dashboard<br/>ubuntu2 · 192.168.1.160"]
    M -- "Active Response<br/>firewall-drop" --> V
```

## 2. Entorno

| Rol | Hostname | IP | Sistema |
|---|---|---|---|
| Atacante | kali | 192.168.1.132 | Kali Linux (Hydra v9.7) |
| Víctima / agente | IvanUbuntu (agente `001`) | 192.168.1.146 | Ubuntu 24.04.3 LTS (VirtualBox) |
| SIEM | ubuntu2 | 192.168.1.160 | Wazuh Manager + Dashboard v4.14.11 |

**Máquina víctima con el agente instalado:**

![IP de la víctima](img/01-victima-ip.png)

**Acceso al dashboard de Wazuh y estado de la API:**

![Login Wazuh](img/02-wazuh-login.png)
![API de Wazuh online](img/03-wazuh-api.png)

---

## 3. Fase 1: Ataque y detección

### 3.1 Fuerza bruta con Hydra

Ataque con el diccionario `rockyou.txt` contra el servicio SSH de la víctima:

```bash
hydra -l <usuario> -P /usr/share/wordlists/rockyou.txt.gz -t 4 ssh://192.168.1.146
```

![Hydra lanzando el ataque](img/04-hydra-fuerza-bruta.png)

### 3.2 Detección en Wazuh

En el módulo **Threat Hunting** aparecen **145 fallos de autenticación** en pocos minutos, mapeados a las técnicas MITRE *Password Guessing*, *SSH* y *Brute Force*.

![145 fallos de autenticación](img/05-dashboard-auth-failures.png)

### 3.3 Acceso conseguido

Con un diccionario reducido, Hydra encuentra la contraseña del usuario:

![Hydra obtiene credenciales](img/06-hydra-credenciales.png)

Wazuh lo detecta con una alerta de **nivel 12** (regla `40112`: *Multiple authentication failures followed by a success*), asociada a *Brute Force* y *Valid Accounts*:

![Alertas de nivel 12](img/07-dashboard-nivel12.png)

En el detalle de la alerta se identifica la IP de origen del atacante (`data.srcip: 192.168.1.132`), el usuario y el log completo de `sshd`:

![Detalle de la alerta](img/08-alerta-detalle.png)

---

## 4. Fase 2: Respuesta automática (Active Response)

### 4.1 Configuración

En `/var/ossec/etc/ossec.conf` del manager se añade un bloque que ejecuta `firewall-drop` cuando saltan las reglas de fuerza bruta SSH:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5763,5712</rules_id>
  <timeout>600</timeout>
</active-response>
```

| Parámetro | Significado |
|---|---|
| `firewall-drop` | Añade una regla `DROP` en `iptables` para la IP de origen |
| `location: local` | Se ejecuta en el agente que generó la alerta (la víctima) |
| `5763` | sshd: fuerza bruta con usuario existente |
| `5712` | sshd: fuerza bruta con usuario inexistente |
| `timeout: 600` | El bloqueo se retira a los 10 minutos |

![Configuración Active Response](img/09-ossec-active-response.png)

```bash
sudo systemctl restart wazuh-manager
```

### 4.2 Comprobación

Al repetir el ataque, Hydra pierde la conexión: *all children were disabled due too many connection errors*.

![Hydra bloqueado](img/10-hydra-bloqueado.png)

En la víctima, `/var/ossec/logs/active-responses.log` registra la ejecución de `firewall-drop` disparada por la regla `5712`:

![Log de active response](img/11-active-responses-log.png)

La IP del atacante queda bloqueada en `iptables`:

```bash
sudo iptables -L -n
```

![iptables con la IP bloqueada](img/12-iptables-drop.png)

Y Wazuh deja constancia del bloqueo con la regla `651` (*Host Blocked by firewall-drop Active Response*):

![Alertas de la regla 651](img/13-alerta-651.png)

---

## 5. Fase 3: Hardening de SSH

Active Response frena el ataque, pero es reactivo: necesita varios fallos para actuar. La solución de fondo es **eliminar la autenticación por contraseña**.

### 5.1 Autenticación por clave pública

Generación del par de claves en el equipo de administración y copia a la víctima:

```bash
ssh-keygen -t ed25519
ssh-copy-id <usuario>@192.168.1.146
```

![ssh-keygen](img/14-ssh-keygen.png)
![ssh-copy-id](img/15-ssh-copy-id.png)
![Acceso con clave](img/16-acceso-con-clave.png)

### 5.2 Configuración de `sshd`

En `/etc/ssh/sshd_config`:

```
PasswordAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
```

```bash
sudo systemctl restart ssh
```

![sshd_config](img/17-sshd-config-hardening.png)

### 5.3 Verificación

Un equipo sin la clave privada ya no puede ni intentar una contraseña:

![Permission denied (publickey)](img/18-password-denegada.png)

Con esto, un ataque de diccionario contra SSH deja de tener sentido.

---

## 6. Mapeo MITRE ATT&CK

| Táctica | Técnica | Evidencia en Wazuh |
|---|---|---|
| Credential Access | T1110 – Brute Force | Reglas 5712 / 5763 |
| Credential Access | T1110.001 – Password Guessing | Fallos de autenticación sshd |
| Initial Access / Persistence | T1078 – Valid Accounts | Regla 40112 (fallos + éxito) |
| Lateral Movement | T1021.004 – Remote Services: SSH | Inicio de sesión por SSH |

---

## 7. Problemas encontrados

- **Hydra muy lento con `rockyou.txt`** (~70 intentos/min con `-t 4`): para demostrar el acceso se usó un diccionario reducido.
- **`Can not create restore file (./hydra.restore) - Permission denied`**: Hydra se lanzó desde `/usr/share/wordlists` sin permisos de escritura. Basta con ejecutarlo desde el directorio personal.
- **Cambios en `ossec.conf` sin efecto** hasta reiniciar `wazuh-manager`.

## 8. Conclusiones y mejoras

- Wazuh detecta la fuerza bruta en tiempo real y la mapea a MITRE sin reglas personalizadas.
- **Active Response contiene el ataque**, pero llega después de varios intentos: con un diccionario corto, el atacante puede acertar antes del bloqueo. Además, la regla `40112` (acceso tras fallos) **no** estaba incluida en `rules_id`.
- **El hardening es la defensa real**: sin autenticación por contraseña, el ataque no tiene superficie.

**Mejoras propuestas:**
- Añadir la regla `40112` al Active Response y valorar un `timeout` mayor o bloqueo repetido.
- Limitar `MaxAuthTries` y restringir usuarios con `AllowUsers`.
- Cambiar el puerto SSH o restringir el acceso por firewall a la red de administración.
- Enviar alertas de nivel ≥ 12 por correo o Slack.
- Doble factor (MFA) para SSH.

---

**Autor:** Iván · Técnico Superior en ASIR (perfil ciberseguridad)
**Herramientas:** Wazuh 4.14 · Kali Linux · Hydra · Ubuntu 24.04 · VirtualBox · iptables · OpenSSH
