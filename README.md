# Práctica 2 – Software Supply Chain Security (ROS 2 lyrical)
Alejandro García

**Repositorio URL:** https://github.com/ftgzm9knrd-ship-it/practica-integration-to-deployment.git

## Escenario
Aplicación ROS 2 para un robot móvil autónomo que usa librerías de terceros, paquetes ROS e imágenes de contenedor. Antes de desplegarla se evalúa la seguridad de su cadena de suministro.
**Trabajo realizado en un repositorio de prueba y en simulación; no se despliega en un robot físico.**

## Objetivos
- Identificar dependencias directas y transitivas.
- Detectar vulnerabilidades conocidas mediante SCA.
- Generar un SBOM.
- Verificar el origen y la integridad de los artefactos.
- Definir security gates en el pipeline CI/CD.

## Estructura del repositorio
```
practica-integration-to-deployment/
├── robot_node.py
├── requirements.txt
├── Dockerfile
├── .trivyignore
├── README.md
├── AI_USAGE.md
├── .gitignore
├── .github/
│   └── workflows/
│       ├── supply-chain.yml
│       └── provenance.yml
├── reports/
└── images/
```


## Parte 1 – Análisis de dependencias (SCA)
1. Identificar dependencias directas y transitivas.
2. Escaneo automático de vulnerabilidades.
3. Clasificar por severidad.
4. Determinar si los componentes vulnerables se usan realmente.
5. Proponer mitigación o remediación.

### Resultados del escaneo de la imagen base

| Dato | Valor |
|---|---|
| Imagen | ros:lyrical-ros-base (Ubuntu 26.04) |
| Digest | ros@sha256:2c189bf7c3778598c7e3146caaad8a5bef6c68a35994656ba1374248e8bab65f |
| Fecha escaneo | 2026-12-02 |
| Escáner | Trivy 0.76.2 |
| Paquetes inventariados (Syft) | 807 |

| Severidad | Nº vulnerabilidades | Con versión corregida |
|---|---|---|
| CRITICAL | 13 | 0 |
| HIGH | 140 | 0 |
| MEDIUM | 499 | 1 |
| LOW | 239 | 0 |

![01-trivy-scan](images/01-trivy-scan.png)
![02-syft-sbom](images/02-syft-sbom.png)

**Hallazgo principal:** las 153 vulnerabilidades CRITICAL y HIGH pertenecen a un único paquete, linux-libc-dev (versión 7.0.0-44.44). Ninguna tiene versión corregida disponible en Ubuntu.

**¿Se usa realmente el componente?** No. linux-libc-dev solo contiene cabeceras para compilar contra el kernel. Un contenedor no ejecuta su propio kernel, sino el del host, por lo que estos CVE no son alcanzables desde la imagen. El riesgo real depende del kernel del equipo donde corre el contenedor (el ordenador del robot).

**Remediación propuesta:**
- linux-libc-dev: sin fix disponible. Excepción documentada y temporal; mantener actualizado el kernel del host; revisar en cada reconstrucción.
- pebble (binario Go, CVE-2026-97054, MEDIUM): Corregido en Go 1.27.4. Reconstruir cuando la imagen base publique la actualización.
- Paquetes Python de la imagen: 0 vulnerabilidades detectadas.

### Comparación Trivy vs Grype

| | Trivy 0.76.2 | Grype 0.122.1 |
|---|---|---|
| Fecha base de datos | 2026-12-02 | 2026-12-06 |
| Total hallazgos | 891 | 683 |
| CRITICAL | 13 | 4 |
| HIGH | 140 | 41 |
| HIGH/CRITICAL con versión corregida | 0 | 45 |
| CVE en común | 79 | 79 |


**Motivos de las diferencias:**
- linux-libc-dev: Trivy reporta 153 HIGH/CRITICAL. Grype los ignora por defecto porque son cabeceras.
- Paquetes Python instalados por apt (cryptography 46.0.5, lxml, wheel, jaraco-context): Grype los cruza con avisos de Python y encuentra 1 CRITICAL y 9 HIGH. Trivy los trata como paquetes de Ubuntu. Algunos pueden ser falsos positivos, ya que Ubuntu aplica parches sin cambiar la versión.
- Binario /usr/bin/fzf (compilado con Go 1.25.0): Grype analiza la librería estándar de Go embebida (3 CRITICAL). Trivy no lo toms como binario Go.


### Clasificación de alcanzabilidad (Grype, HIGH/CRITICAL)

| Componente | Hallazgos | ¿Lo usa el nodo ROS 2? | Acción |
|---|---|---|---|
| fzf (Go stdlib 1.25.0) | 3 CRITICAL, 32 HIGH | No: herramienta interactiva de terminal | Eliminar de la imagen de producción |
| cryptography 46.0.5 | 1 CRITICAL, 5 HIGH | No en este nodo; sí si se activa SROS2 (seguridad DDS) | Actualizar a ≥ 46.0.7 / verificar parche de Ubuntu |
| lxml, wheel, jaraco-context | 3 HIGH | No: herramientas de build y empaquetado | Eliminar de la imagen de ejecución |
| linux-libc-dev | 153 (solo Trivy) | No: cabeceras del kernel | Excepción documentada; mantener actualizado el kernel del host |

**Pregunta de discusión:** ¿La presencia de un CVE crítico implica necesariamente que el robot está expuesto a un riesgo crítico? 

No. Un CVE crítico no implica necesariamente un riesgo crítico para el robot. Hay que valorar si el componente se ejecuta, si está expuesto a la red o a entradas no confiables y qué consecuencias físicas tendría. En esta imagen, la mayoría de hallazgos graves están en componentes que el nodo no usa, por lo tanto, deben eliminarse o vigilarse, porque una herramienta puede usarse por un atacante.


## Parte 2 – SBOM
1. Generar un SBOM (CycloneDX o SPDX).
2. Identificar nombres, versiones, licencias y relaciones de dependencia.
3. Comparar el SBOM del repositorio con el de la imagen.
4. Actualizar una dependencia y regenerar el SBOM.
5. Analizar las diferencias.

**Pregunta de discusión:** ¿Un SBOM aporta evidencia de que el software es seguro?

### 2.1 – 2.3 SBOM del código vs SBOM de la imagen

Se construye una imagen propia (Dockerfile) a partir de la misma imagen base escaneada en la Parte 1, fijada por digest, añadiendo robot_node.py y requirements.txt. Así el SBOM de la imagen representa la aplicación y no solo la base.

```bash
docker build -t robot-demo:1.0 .
syft dir:. --exclude './reports/**' --exclude './images/**' --exclude './.git/**' -o cyclonedx-json > reports/source-sbom.json
syft robot-demo:1.0 -o cyclonedx-json > reports/app-sbom-v1.json
```

| | SBOM del código | SBOM de la imagen |
|---|---|---|
| Formato | CycloneDX 1.7 (Syft 1.57.2) | CycloneDX 1.7 (Syft 1.57.2) |
| Paquetes | 4 | 816 (608 deb, 195 Python, 13 Go) |
| Dependencia directa requests | 2.25.1 | 2.25.1 |
| Dependencias transitivas | ninguna | urllib3, idna, chardet, certifi |
| GitHub Actions del workflow | 3 | OK |
| Paquetes del SO y de ROS 2 | OK | NOK |

![03-docker-build-run](images/03-docker-build-run.png)
![04-syft-source-vs-image](images/04-syft-source-vs-image.png)
![05-diff-source-vs-image](images/05-diff-source-vs-image.png)

**Licencias:**

| Componente | Versión | Licencia |
|---|---|---|
| requests | 2.25.1 | Apache-2.0 |
| urllib3 | 1.26.20 | MIT |
| certifi | 2026.11.20 | MPL-2.0 |
| idna | 2.10 | "BSD-like" |
| chardet | 4.0.0 | LGPL |

![06-licencias](images/06-licencias.png)

**Diferencias y huecos de cobertura:**
- El SBOM del código solo ve lo declarado en requirements.txt. Cuando pip install se ejecuta en el docker build, pip decide en ese momento qué versión de urllib3, idna, etc. instalar: la más nueva que sea compatible.
- El SBOM del código incluye las GitHub Actions del workflow, que también forman parte de la cadena de suministro. El @v4 es un tag, y el dueño del repositorio de la action puede moverlo a otro commit cuando quiera.
- El SBOM de la imagen incluye cientos de paquetes del SO y de ROS 2 que no aparecen en el repositorio.

### Vulnerabilidades de nuestra capa (Grype sobre robot-demo:1.0)

Total imagen: 720 hallazgos (683 en la imagen base). 13 provienen de las dependencias Python añadidas:

| Paquete | Tipo | Nº CVE | Severidad máx. | Versión corregida |
|---|---|---|---|---|
| urllib3 1.26.20 | transitiva | 7 | HIGH (5) | ≥ 2.8.0 |
| requests 2.25.1 | directa | 4 | MEDIUM | ≥ 2.33.0 |
| idna 2.10 | transitiva | 2 | MEDIUM | ≥ 3.15 |

![07-grype-app-v1](images/07-grype-app-v1.png)

Los fixes de urllib3 están en la rama 2.x, pero requests 2.25.1 exige urllib3 < 1.27. La transitiva no se puede corregir sin actualizar la dependencia directa.

**Alcanzabilidad:** robot_node.py no importa requests, por lo que ninguno de estos CVE es alcanzable hoy. Aun así, una dependencia instalada y no usada solo añade superficie de ataque.
Remediación: actualizarla (ver 2.4) o eliminarla de requirements.txt si no se necesita.

**Pregunta de discusión:** ¿Un SBOM aporta evidencia de que el software es seguro?
No. Un SBOM es un inventario: indica qué componentes y versiones contiene el software, pero no si esos componentes son seguros. Es como la lista de ingredientes de un alimento: dice qué lleva, no si está en mal estado.

### 2.4 – 2.5 Actualización de dependencia y comparación de SBOMs

Se actualiza la dependencia directa a la última versión disponible y se reconstruye la imagen:

```bash
pip3 index versions requests        # última versión: 2.34.2
echo "requests==2.34.2" > requirements.txt
docker build -t robot-demo:2.0 .
syft robot-demo:2.0 -o cyclonedx-json > reports/app-sbom-v2.json
diff -u reports/image-v1.tsv reports/image-v2.tsv > reports/diff-sbom-v1-vs-v2.txt
```

**Cambios en el SBOM (4 de 816 paquetes):**

| Componente | v1 | v2 | Tipo de cambio |
|---|---|---|---|
| requests | 2.25.1 | 2.34.2 | Actualización (directa) |
| urllib3 | 1.26.20 | 2.8.0 | Cambio de versión mayor (transitiva) |
| idna | 2.10 | 3.21 | Cambio de versión mayor (transitiva) |
| chardet | 4.0.0 | – | Eliminado |
| charset-normalizer | – | 3.5.3 | Nuevo componente |
| certifi | 2026.11.20 | 2026.11.20 | Sin cambios |

El resto de paquetes (Ubuntu y ROS 2) no cambia porque la imagen base está fijada por digest.

**Árbol de dependencias:**

```
v1                                   v2
requests 2.25.1                      requests 2.34.2
├── urllib3 1.26.20                  ├── urllib3 2.8.0
│   ├── certifi                      ├── idna 3.21
│   └── idna                         ├── charset-normalizer 3.5.3
├── idna 2.10                        └── certifi 2026.11.20
├── chardet 4.0.0
└── certifi 2026.11.20
```

**Licencias:** desaparece la licencia LGPL de chardet (sustituido por charset-normalizer, MIT) e idna pasa de "BSD-like" a un identificador SPDX válido (BSD-3-Clause).

**Vulnerabilidades (Grype):**

| | v1 | v2 |
|---|---|---|
| Total imagen | 720 | 707 |
| CVE en dependencias Python de la app | 13 | 0 |


![08-docker-build-v2](images/08-docker-build-v2.png)
![09-diff-sbom-v1-v2](images/09-diff-sbom-v1-v2.png)
![10-arbol-dependencias-v1-v2](images/10-arbol-dependencias-v1-v2.png)
![11-grype-app-v2](images/11-grype-app-v2.png)

**Análisis:**
- Actualizar requirements.txt cambió cuatro componentes de la imagen, incluido uno que desaparece y otro nuevo. Las dependencias cambian sin que el repositorio las mencione, lo que confirma la necesidad de regenerar el SBOM en cada build.
- Las 13 vulnerabilidades de nuestra capa desaparecen. Las 707 restantes pertenecen a la imagen base y deben gestionarse por separado (Parte 1).
- Al cambiar de versión mayor (urllib3 1.x a 2.x) puede haber cambios incompatibles.


## Parte 3 – Provenance
1. Identificar repositorio, commit, entorno de build y workflow.
2. Calcular el digest y generar la attestation de provenance.
3. Firmar el artefacto y verificar la firma.
4. Modificar el artefacto y repetir la verificación.


### 3.1 Repositorio, commit, entorno de build y workflow

**Repositorio URL:** https://github.com/ftgzm9knrd-ship-it/practica-integration-to-deployment.git

**Entornos de build:**
Compilador utilizado: Apple Clang
Versión: 21.0.0
Target: arm64-apple-darwin27.2.0

**Evidencia del build** 
Ninguna verificable por terceros. 
Attestation SLSA v1 verificada (ver 3.5): commit 05966938d845916939b517bb7ec66e16ba2f9341, ejecución 47713045675


![11b-repo-commit-entorno](images/11b-repo-commit-entorno.png)


### 3.2 – 3.4 Firma del SBOM y detección de manipulación

Se firma el SBOM de la versión actual de la aplicación (`reports/app-sbom-v2.json`) con un par de claves Cosign (v3.1.6).

```bash
cosign generate-key-pair
shasum -a 256 reports/app-sbom-v2.json
cosign sign-blob --key cosign.key --bundle reports/app-sbom-v2.bundle.json reports/app-sbom-v2.json
cosign verify-blob --key cosign.pub --bundle reports/app-sbom-v2.bundle.json reports/app-sbom-v2.json
```

![12-cosign-keypair](images/12-cosign-keypair.png)
![13-cosign-sign-verify](images/13-cosign-sign-verify.png)

**Prueba de manipulación:** se copia el SBOM, se añade una línea y se verifica la copia con la firma original.

| Archivo | SHA-256 | Verificación | Código de salida |
|---|---|---|---|
| app-sbom-v2.json | 512b3a050fc09eb68c7a703061af09acb01c0f46ad2b0f701b3b7db6711586db | Verified OK | 0 |
| app-sbom-v2-modified.json | b3f382f2be80a5916a2463cc9ec12c1c91bfa866cc195cf254acdf7dabd46479 | Invalid signature | 1 |

![14-cosign-tampering](images/14-cosign-tampering.png)

**Análisis:**
- Añadir una sola línea cambia por completo el digest, por lo que la firma deja de corresponder al contenido y la verificación falla con código de salida distinto de 0. En un pipeline, ese código bloquearía la siguiente etapa.
- Gestión de claves: cosign.key está excluida en .gitignore y protegida con contraseña solo se publica cosign.pub. La confianza en la clave pública debe establecerse por un canal independiente: si un atacante sustituye la clave pública del repositorio, podría firmar con la suya.
- Alcance: firmar el SBOM autentica ese archivo, no la imagen ni su proceso de build. Para saber cómo y desde qué código se construyó un artefacto se necesita la provenance (siguiente apartado).


**Pregunta de discusión:** ¿Una firma digital válida garantiza que el artefacto no tiene vulnerabilidades ni código malicioso?

No. Una firma válida solo garantiza dos cosas: que el contenido no ha cambiado desde que se firmó y que lo firmó quien posee la clave privada. No dice nada sobre la calidad o la seguridad de lo firmado.


### 3.2 y 3.5 Build provenance con GitHub Actions

El workflow provenance.yml empaqueta robot_node.py en robot-demo.tar.gz, genera una attestation de provenance con actions/attest-build-provenance y publica el artefacto. Se ejecuta manualmente (workflow_dispatch).

![15-actions-run](images/15-actions-run.png)
![16-attestation-github](images/16-attestation-github.png)

**Descarga y digest del artefacto:**

```bash
gh run download 47713045675 -n robot-demo
shasum -a 256 robot-demo.tar.gz
# 225a6186102f3655631759954179fa02a9253492906fab3bec668aed2c80c814
```

![17-download-digest.png](images/17-download-digest.png)

**Verificación de la provenance:**

```bash
gh attestation verify robot-demo.tar.gz \
  --repo ftgzm9knrd-ship-it/practica-integration-to-deployment \
  --signer-workflow ftgzm9knrd-ship-it/practica-integration-to-deployment/.github/workflows/provenance.yml
```

Política aplicada en la verificación:

| Criterio | Significado |
|---|---|
| Predicate type https://slsa.dev/provenance/v1 | Es una attestation de provenance SLSA v1 |
| Source Repository URI | Construido desde este repositorio |
| Subject Alternative Name | Firmado por provenance.yml desde refs/heads/main |
| OIDC Issuer token.actions.githubusercontent.com | Identidad emitida por GitHub Actions |

![18-attestation-verify-ok](images/18-attestation-verify-ok.png)

**Afirmaciones** (reports/attestation-verify.json) comparadas con el repositorio:

| Dato | Attestation | Repositorio / descarga | Coincide |
|---|---|---|---|
| Digest | sha256:225a6186…2c80c814 | shasum del artefacto descargado |
| Commit | 05966938d845916939b517bb7ec66e16ba2f9341 | git rev-parse HEAD |
| Workflow | .github/workflows/provenance.yml @ refs/heads/main | Workflow del repositorio |
| Ejecución | actions/runs/47713045675/attempts/1 | Ejecución lanzada |

![19-attestation-claims](images/19-attestation-claims.png)

**Pruebas negativas:**

| Prueba | Resultado | Código de salida | Motivo |
|---|---|---|---|
| Artefacto modificado (sha256:0dad9227…) | HTTP 404: Not Found | 1 | No existe ninguna attestation para ese digest |
| Artefacto original exigiendo otro-workflow.yml | Sigstore verification failed | 1 | La attestation existe, pero no cumple la política: la firmó otro workflow |

![Pruebas negativas](images/21-attestation-tampering.png)

**Análisis:**
- Firma vs provenance: en 3.4 se firmó con una clave propia (cosign.key), que hay que custodiar.
Aquí no hay clave privada: GitHub emite una identidad temporal (OIDC) para el workflow y Sigstore firma con ella. La firma queda ligada a "este repositorio + este workflow + este commit".
- La provenance responde a cómo se construyó, no solo a quién lo firmó: vincula el digest del artefacto con el commit de origen, el workflow y la ejecución concreta.
- Verificar la existencia no basta: la prueba b) demuestra que un artefacto auténtico debe rechazarse si no lo produjo el workflow esperado. La verificación debe fijar el repositorio y el workflow.
- Limitaciones: la attestation prueba el origen, no la calidad. Las actions del workflow están referenciadas por tag (@v4, @v2) en lugar de por SHA, y el workflow puede ejecutarse desde cualquier rama; ambos puntos se refuerzan en la Parte 4.


## Parte 4 – Integración en CI/CD
Source → SCA → Build → SBOM → Sign → Attest → Verify → Deploy

- Condiciones de fallo del pipeline.
- SBOM y provenance guardados como artefactos.
- Verificación obligatoria antes del despliegue.
- Procedimiento de gestión de excepciones.

> **Security gate:** un artefacto no se despliega si no se puede verificar su integridad o su provenance.

### Pipeline implementado

Archivo: .github/workflows/supply-chain.yml. Se ejecuta en cada push a main, en cada Pull Request hacia main y manualmente.

| Job | Qué hace | Herramienta |
|---|---|---|
| 1. SCA del código | Escanea las dependencias declaradas (requirements.txt) | Trivy fs |
| 2. Build, SBOM y escaneo | Construye la imagen, genera el SBOM CycloneDX y escanea la imagen | Docker, Syft, Trivy image |
| 3. Firma y attestation | Firma el SBOM sin clave privada (OIDC) y genera provenance del artefacto y del SBOM | Cosign keyless, attest-build-provenance |
| 4. Verificación | Verifica la firma y la provenance exigiendo este repositorio y este workflow | Cosign, gh attestation verify |
| 5. Deploy | Despliegue simulado; solo si todo lo anterior pasa | – |

Las herramientas usan versiones fijas (Trivy 0.76.2, Syft 1.57.2, Cosign 3.1.6), las mismas que en el análisis local. Cada job pide solo los permisos que necesita (`id-token: write` solo en la firma).

![22-pipeline-verde](images/22-pipeline-verde.png)

### Condiciones de fallo (security gates)

| Condición | Job | Decisión |
|---|---|---|
| Vulnerabilidad HIGH/CRITICAL **con versión corregida** en las dependencias declaradas | 1 | Bloquea |
| Vulnerabilidad HIGH/CRITICAL **con versión corregida** en la imagen construida | 2 | Bloquea |
| Fallo al construir la imagen o al generar el SBOM | 2 | Bloquea |
| Fallo al firmar o al generar la attestation | 3 | Bloquea |
| Firma del SBOM inválida o de otra identidad | 4 | Bloquea |
| Provenance inexistente, inválida o de otro repositorio/workflow | 4 | Bloquea |
| Ejecución desde un Pull Request o una rama distinta de main | 5 | Se verifica, pero no se despliega |

En la Parte 1, las 153 vulnerabilidades HIGH/CRITICAL de la imagen base (linux-libc-dev) no tienen versión corregida. Bloquear por ellas dejaría el pipeline siempre en rojo sin acción posible. La política es: **lo que tiene arreglo, bloquea; lo que no, se documenta y se revisa** en cada ejecución. Como se indica en las notas de clase.

### Evidencias guardadas como artefactos

Cada ejecución publica sus evidencias, incluso cuando un escaneo falla.
sca-report: Informe Trivy del código.
build-evidence: SBOM (sbom.json), informe Trivy de la imagen y robot-demo.tar.gz.
signed-evidence: Lo anterior más la firma del SBOM (sbom.bundle.json).

![23-pipeline-artifacts](images/23-pipeline-artifacts.png)

### Verificación obligatoria antes del despliegue

El job de deploy depende del de verificación. Si la firma o la provenance no se pueden verificar, el despliegue no se ejecuta. La verificación no se limita a comprobar que existe una attestation: exige el repositorio y el workflow concretos, tal como se comprobó en la prueba negativa de la Parte 3.

![24-pipeline-verify](images/24-pipeline-verify.png)
![25-pipeline-deploy](images/25-pipeline-deploy.png)

Notificación en Discord:

![26-discord-ok](images/26-discord-ok.png)

### Prueba del security gate

Se abrió un Pull Request desde la rama prueba-gate que reintroduce requests==2.25.1:

Build y escaneo de imagen falla porque urllib3 1.26.20 instalada en la imagen tiene CVE HIGH con versión corregida. El resto de procesos no se llega a ejecutar porque el gate interrumpe la tarea.

![27-pr-checks-fallidos](images/27-pr-checks-fallidos.png)
![28-pipeline-bloqueado](images/28-pipeline-bloqueado.png)
![29-gate-log](images/29-gate-log.png)

Notificación en Discord:

![30-discord-fallo](images/30-discord-fallo.png)

El Pull Request se cerró sin fusionar. La prueba confirma que **escanear solo el código no es suficiente**.

### Gestión de excepciones

Cuando una vulnerabilidad bloquea el pipeline pero no puede corregirse a tiempo, se aplica este procedimiento:

1. **Análisis:** se documenta la CVE, el componente, si es alcanzable desde la aplicación y su impacto en el robot (Parte 1).
2. **Propuesta:** se abre un Pull Request que añade la excepción a .trivyignore.yaml, con justificación y fecha de caducidad obligatorias.
3. **Aprobación:** el Pull Request debe revisarlo una persona distinta del autor.
4. **Caducidad:** la excepción expira automáticamente (expired_at) y a partir de esa fecha el pipeline vuelve a bloquear.
5. **Seguimiento:** antes de la caducidad se revisa si ya existe un fix, de lo contrario, se repite el proceso.


Ejemplo de excepción:

```yaml
vulnerabilities:
  - id: CVE-XXXX-XXXXX
    statement: "Componente no alcanzable desde robot_node.py. Pendiente de fix del proveedor. Aprobado por <responsable> en PR #N."
    expired_at: 2027-01-31
```

Actualmente **.trivyignore.yaml** no contiene ninguna excepción.

## Pregunta final
¿Autorizarías el despliegue de este artefacto en un robot autónomo físico? Justifica la decisión con la evidencia disponible e identifica los riesgos restantes.

No. El artefacto se considera apto únicamente para una **liberación controlada en simulación**, no para el despliegue físico.

### Evidencias a favor
- Dependencias Python sin vulnerabilidades conocidas detectadas.
- SBOM generado y firmado en cada build.
- Integridad y provenance verificadas mediante pruebas.
- Pipeline con controles que bloquean cambios que no cumplen los requisitos de seguridad.

### Riesgos pendientes
- Vulnerabilidades HIGH/CRITICAL en paquetes de la imagen base.
- Diferencias de detección entre Trivy y Grype.
- Imagen con herramientas y paquetes innecesarios para ejecución.
- GitHub Actions referenciadas mediante tags y herramientas descargadas durante la ejecución.
- Ausencia de monitorización del comportamiento del robot.


Los controles de la cadena de suministro son necesarios, pero no garantizan por sí solos la seguridad de un robot físico.
Antes del despliegue sería necesario completar las pruebas de **safety**, validar la parada de emergencia y disponer de un plan de rollback probado.
