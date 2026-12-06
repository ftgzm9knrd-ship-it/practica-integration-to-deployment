# Práctica 2 – Software Supply Chain Security (ROS 2 Jazzy)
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

## Tarea 1 – Análisis de dependencias (SCA)
1. Identificar dependencias directas y transitivas.
2. Escaneo automático de vulnerabilidades.
3. Clasificar por severidad.
4. Determinar si los componentes vulnerables se usan realmente.
5. Proponer mitigación o remediación.

**Pregunta de discusión:** ¿La presencia de un CVE crítico implica necesariamente que el robot está expuesto a un riesgo crítico?

### Resultados del escaneo de la imagen base

| Dato | Valor |
|---|---|
| Imagen | `ros:lyrical-ros-base` (Ubuntu 26.04) |
| Digest | `ros@sha256:2c189bf7c3778598c7e3146caaad8a5bef6c68a35994656ba1374248e8bab65f` |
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

**Hallazgo principal:** las 153 vulnerabilidades CRITICAL y HIGH pertenecen a un único paquete, `linux-libc-dev` (versión 7.0.0-44.44). Ninguna tiene versión corregida disponible en Ubuntu.

**¿Se usa realmente el componente?** No. `linux-libc-dev` solo contiene cabeceras para compilar contra el kernel. Un contenedor no ejecuta su propio kernel, sino el del host, por lo que estos CVE no son alcanzables desde la imagen. El riesgo real depende del kernel del equipo donde corre el contenedor (el ordenador del robot).

**Remediación propuesta:**
- `linux-libc-dev`: sin fix disponible. Excepción documentada y temporal; mantener actualizado el kernel del host; revisar en cada reconstrucción.
- `pebble` (binario Go, CVE-2026-97054, MEDIUM): Corregido en Go 1.27.4. Reconstruir cuando la imagen base publique la actualización.
- Paquetes Python de la imagen: 0 vulnerabilidades detectadas.