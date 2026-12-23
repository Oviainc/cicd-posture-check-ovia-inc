# CI/CD Posture Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de postura frente a compromisos CI/CD, creado por OVIA: un verificador de postura local y sin conexión para una organización de GitHub y la configuración CI que la rodea, que trabaja a partir de un inventario que el operador exporta y suministra, y que abarca miembros, tokens, repositorios y configuración de flujos de trabajo. Nada de lo suministrado al verificador sale de la máquina.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para todo un patrimonio, con versiones actualizadas y triaje en todo un patrimonio, es la capa de pago que se encuentra detrás.

## Historia

Cuando una canalización CI se ve comprometida, el radio de impacto es toda la organización: cada repositorio al que los tokens pueden acceder, cada flujo de trabajo que se ejecuta sobre la base de la confianza. Las preguntas sobre la postura merecen respuestas antes de que un incidente las plantee, y las respuestas se encuentran en la configuración que el operador ya posee. Este verificador lee ese inventario exportado de forma local y puntúa la postura, sin acceso a la red y sin gestionar credenciales.

# Verificador de postura frente a compromisos CI/CD

Un verificador de postura local y sin conexión para una organización de GitHub y la configuración CI que rodea a la organización. Python 3, solo biblioteca estándar, sin acceso a la red. Nada de lo suministrado al verificador sale de la máquina.

**El inventario lo exporta y lo suministra el operador.** Un operador exporta o reúne un inventario JSON de su propia organización, miembros, tokens, repositorios, valores predeterminados de flujos de trabajo, entornos, secretos, y entrega el archivo al verificador. El verificador no comprueba nada en vivo: sin llamadas a la API de GitHub, sin sondeos en vivo, sin uso de credenciales. Cada veredicto describe el inventario suministrado, exactamente como fue suministrado, y nada más allá del inventario suministrado.

## El caso que codifica el verificador

Resumen del caso, según la propia divulgación de 1Password sobre el incidente de noviembre de 2026 (la investigación comenzó el 19 de noviembre de 2026; consulte la propia divulgación para obtener actualizaciones, correcciones y cualquier hallazgo posterior): la cuenta corporativa de GitHub de un empleado se vio comprometida. Esa única cuenta accedió al código fuente, permitió que se enviara código malicioso hacia los servicios backend, abrió el acceso CI/CD y descargó un subconjunto de metadatos administrativos de clientes. El contenido de las bóvedas nunca fue accesible: por diseño, el producto resistió. La canalización que rodea al producto no resistió.

La lección que codifica el verificador: un compromiso deja de ser un evento de una sola cuenta cuando una cuenta posee acceso permanente, derechos de envío a rutas de producción, tokens amplios y secretos CI a su alcance. Cada verificación siguiente corresponde a un paso de esa ruta.

## Uso

```bash
python3 cicd_posture_check.py --inventory path/to/inventory.json
python3 cicd_posture_check.py path/to/inventory.json
python3 cicd_posture_check.py --inventory path/to/inventory.json --json
```

Los ejemplos resueltos se incluyen en `samples/`:

```bash
python3 cicd_posture_check.py --inventory samples/weak-posture-org.json
python3 cicd_posture_check.py --inventory samples/hardened-org.json
```

Códigos de salida: `1` cuando existe algún hallazgo crítico, `0` en caso contrario, `2` ante un error de uso o de entrada. Con `--json`, el informe se imprime como JSON analizable con resultados por verificación, recuentos de hallazgos, la puntuación y el veredicto.

Salida de ejemplo, muestra de postura débil (recortada):

```text
[FLAG] Single-account blast radius
       (critical) SSO is not enforced for the organisation...
       (critical) owner a.founder holds standing owner access with
       two-factor authentication disabled...
[FLAG] Unprotected release paths
       (critical) Repo backend-api: unprotected default branch
       combined with zero required reviews...
Score: 0 of 8 checks passed.
Findings: 6 critical, 14 high, 5 medium, 0 unknown.
Overall: FINDINGS TO CLOSE
```

## Esquema del inventario

El nivel superior es un objeto JSON. Un campo ausente del inventario se trata como **unknown** y se señala con honestidad, nunca se aprueba en silencio, porque una laguna en la exportación no es prueba de un control.

```json
{
  "organisation": {
    "sso_enforced": true,
    "two_factor_required": true,
    "member_count": 38
  },
  "members": [
    {"login": "a.founder", "role": "owner",
     "two_factor_enabled": true, "last_active_days": 2,
     "outside_collaborator": false}
  ],
  "tokens": [
    {"type": "fine-grained PAT", "scopes": ["contents:read"],
     "age_days": 40, "expires": true, "owner": "c.dev"}
  ],
  "repos": [
    {"name": "backend-api", "visibility": "private",
     "production": true,
     "branch_protection": {
       "protected": true, "required_reviews": true,
       "required_review_count": 2, "codeowners_enforced": true,
       "signed_commits_required": true},
     "default_workflow_permissions": "read",
     "actions_policy": "selected",
     "third_party_actions": [
       {"uses": "actions/checkout", "pinned_to": "sha"}],
     "self_hosted_runners": false, "public_repo": false,
     "environments": [
       {"name": "production", "required_reviewers": true,
        "secrets_count": 6}],
     "secrets": [{"name": "DEPLOY_TOKEN", "last_rotated_days": 60}]}
  ]
}
```

Notas sobre los campos:

- `members[].role`: `owner`, `admin` o `member`.
- `tokens[].type`: `classic PAT`, `fine-grained PAT`, `deploy key` o `app token`. Un `tokens[].repo` opcional indica el repositorio al que pertenece una deploy key.
- `repos[].production`: marcador opcional para un repositorio de lanzamiento / producción. Cuando el marcador está ausente, un repositorio que contiene un entorno llamado `production` cuenta como repositorio de producción.
- `repos[].actions_policy`: `all`, `selected` o `local only`.
- `third_party_actions[].pinned_to`: `sha`, `tag` o `branch`.
- `public_repo` puede omitirse cuando `visibility` indica `public` o `private`; el verificador lee cualquiera de los dos campos.

## Las ocho verificaciones, asignadas a la ruta del incidente

1. **Radio de impacto de una sola cuenta**: el paso de la cuenta comprometida. Señala a propietarios/administradores sin autenticación de dos factores, la ausencia de obligación de 2FA en toda la organización y la falta de aplicación de SSO. La gravedad aumenta a crítica cuando las debilidades se combinan: SSO desactivado junto con la ausencia de obligación de 2FA en toda la organización, o una cuenta privilegiada sin 2FA en una organización que no exige 2FA.
2. **Acceso obsoleto**: acceso permanente que nadie vigila. Los miembros y colaboradores externos inactivos durante más de 90 días se señalan como altos; los propietarios/administradores inactivos durante más de 90 días se señalan como críticos.
3. **Tokens demasiado amplios**: las claves que deja tras de sí una cuenta comprometida. Los PAT clásicos con ámbitos `repo` o `admin` se señalan como altos; los tokens sin caducidad se señalan como altos; las deploy keys con acceso de escritura se señalan como altas; los tokens con más de 180 días se señalan como medios.
4. **Rutas de lanzamiento sin protección**: el paso de envío. La rama predeterminada sin protección, cero revisiones requeridas, CODEOWNERS no aplicado y commits sin firmar permitidos se señalan cada uno como altos; la rama sin protección combinada con cero revisiones requeridas se señala como crítica.
5. **Valores predeterminados de permisos CI**: la puerta CI/CD abierta. Los permisos predeterminados del token de flujo de trabajo establecidos en `write` se señalan como altos; una política de acciones de `all` se señala como media.
6. **Acciones de terceros sin fijar**: código de terceros dentro de la canalización. Las acciones fijadas a una etiqueta o a una rama en lugar de a un SHA de commit completo se señalan como medias, y como altas en repositorios de producción.
7. **Runners autohospedados en repositorios públicos**: el código de pull requests de forks que se ejecuta en las propias máquinas del operador se señala como crítico.
8. **Puertas de entorno y rotación de secretos**: secretos CI a su alcance. Un entorno de producción que contiene secretos sin revisores requeridos se señala como alto; un secreto sin rotar durante más de 365 días se señala como medio.

## Veredictos y puntuación

El informe puntúa las verificaciones superadas sobre ocho, enumera cada hallazgo con la prueba del inventario que respalda el hallazgo y se cierra con uno de dos veredictos:

- **POSTURE HOLDS ON SUPPLIED INVENTORY**: sin hallazgos críticos ni altos. Los hallazgos medios y desconocidos se siguen imprimiendo y siguen contando en contra de la puntuación.
- **FINDINGS TO CLOSE**: al menos un hallazgo crítico o alto, enumerado en su totalidad.

La advertencia se imprime con cada informe: el veredicto abarca solo el inventario suministrado, y la sesión activa de una cuenta comprometida no es visible para un análisis de postura.

## Límites documentados

- **Solo datos suministrados.** El verificador lee un archivo JSON. Los datos de exportación incorrectos u obsoletos producen un veredicto incorrecto u obsoleto, y todo lo que la exportación omitió queda sin examinar.
- **Postura, no detección.** El verificador no puede ver una sesión activa, un token en vivo en uso, un envío que ya ocurrió ni ningún comportamiento en tiempo de ejecución. Un veredicto favorable no es prueba de que no haya un compromiso en curso.
- **Forma de GitHub.** El esquema modela organizaciones de GitHub y GitHub Actions. Otras forjas y sistemas CI necesitan un inventario traducido al esquema, y las decisiones de traducción corresponden al operador.
- **Los umbrales se declaran, no se ocultan.** 90 días para el acceso obsoleto, 180 días para la antigüedad de los tokens, 365 días para la rotación de secretos. Los operadores que aplican umbrales más estrictos deben leer los hallazgos medios como avisos, no como aprobaciones.
- **Marcado de producción.** Las verificaciones que ponderan los repositorios de producción se basan en el marcador `production` o en un nombre de entorno `production` en el inventario. Un repositorio de producción sin marcar se puntúa como un repositorio normal en las verificaciones en las que la gravedad depende de la marca.
- **Juicio de patrón, no prueba.** Una señal indica que el inventario suministrado coincide con un paso de la ruta de compromiso divulgada. Cerrar un hallazgo sigue requiriendo una decisión humana en el sistema en vivo, seguida de una exportación nueva y una nueva ejecución.

## Orden de corrección

Cierre primero los hallazgos críticos: cuentas privilegiadas sin 2FA bajo una política organizativa débil, propietarios obsoletos, ramas sin protección con cero revisiones requeridas y runners autohospedados en repositorios públicos. Después, los hallazgos altos: tokens amplios y sin caducidad, valores predeterminados de escritura en CI, entornos de producción sin revisores. Fije cada acción de terceros a un SHA de commit completo, rote los secretos que superen la marca de un año y retire el acceso a las cuentas inactivas durante más de 90 días, o registre una excepción nominativa con una fecha de revisión.

## Pruebas

Las pruebas unitarias sin conexión abarcan cada verificación, la regla de honestidad ante campos ausentes, el cálculo de la puntuación, ambas muestras, los códigos de salida de la CLI, la salida JSON y una prueba de guarda que afirma que el código fuente del verificador no contiene módulos de red ni de creación de procesos:

```bash
python3 -m unittest test_cicd_posture_check -v
```

## Fuentes

- La propia divulgación pública de 1Password sobre el incidente de noviembre de 2026 (la investigación comenzó el 19 de noviembre de 2026): el resumen del caso anterior sigue la divulgación; vuelva a consultar la divulgación para obtener actualizaciones antes de confiar en cualquier detalle.

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
