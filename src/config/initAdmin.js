const bcrypt = require("bcrypt")
const db = require("./database")
const logger = require("./logger")

/**
 * Asegura que la tabla `usuarios` tenga la columna `username`,
 * que `email` permita NULL, y que exista un usuario administrador por defecto:
 *   usuario: admin
 *   contraseña: admin
 *
 * Es idempotente: no sobrescribe la contraseña si el usuario `admin` ya existe.
 */
const ensureUsernameAndDefaultAdmin = async () => {
  try {
    // 1. Verificar si la columna `username` existe en `usuarios`
    const columns = await db.query("SHOW COLUMNS FROM usuarios LIKE 'username'")

    if (columns.length === 0) {
      logger.info("Agregando columna 'username' a la tabla usuarios...")

      await db.query("ALTER TABLE usuarios ADD COLUMN username VARCHAR(50) NULL UNIQUE AFTER id")

      try {
        await db.query("ALTER TABLE usuarios ADD INDEX idx_username (username)")
      } catch (idxErr) {
        // Ignorar si ya existe el índice
      }

      try {
        await db.query("ALTER TABLE usuarios MODIFY COLUMN email VARCHAR(100) NULL")
      } catch (emailErr) {
        logger.warn("No se pudo modificar columna email a NULL", { error: emailErr.message })
      }

      // Poblar username para usuarios existentes usando la parte antes del @ del email
      const existingUsers = await db.query("SELECT id, email FROM usuarios WHERE username IS NULL")
      for (const u of existingUsers) {
        if (!u.email) continue
        const base = u.email
          .split("@")[0]
          .toLowerCase()
          .replace(/[^a-z0-9._-]/g, "")
          .slice(0, 40)
        if (!base) continue
        const candidate = base === "admin" ? `admin_${u.id}` : base
        try {
          await db.query("UPDATE usuarios SET username = ? WHERE id = ?", [candidate, u.id])
        } catch (updErr) {
          await db.query("UPDATE usuarios SET username = ? WHERE id = ?", [`${base}_${u.id}`, u.id])
        }
      }

      logger.info("Columna 'username' configurada correctamente en usuarios")
    }

    // 2. Asegurar usuario por defecto `admin` con contraseña `admin`
    const existingAdmin = await db.query("SELECT id FROM usuarios WHERE LOWER(username) = 'admin' LIMIT 1")

    if (existingAdmin.length === 0) {
      const hashedPassword = await bcrypt.hash("admin", 12)

      // Verificar si el email por defecto ya está usado para evitar choque UNIQUE
      const emailCheck = await db.query("SELECT id FROM usuarios WHERE email = 'admin@milolubricantes.com' LIMIT 1")
      const defaultEmail = emailCheck.length === 0 ? "admin@milolubricantes.com" : null

      const result = await db.query(
        `INSERT INTO usuarios (username, email, password, nombre, rol, activo, creado_en)
         VALUES ('admin', ?, ?, 'Administrador', 'admin', 1, NOW())`,
        [defaultEmail, hashedPassword],
      )

      const newAdminId = result.insertId

      // Asignar primera sucursal activa al nuevo usuario admin
      const sucursales = await db.query("SELECT id FROM sucursales WHERE activo = 1 ORDER BY id ASC LIMIT 1")
      if (sucursales.length > 0) {
        await db.query(
          `INSERT IGNORE INTO usuario_sucursales (usuario_id, sucursal_id, es_principal)
           VALUES (?, ?, 1)`,
          [newAdminId, sucursales[0].id],
        )
      }

      logger.info("Usuario administrador por defecto creado (usuario: admin)")
    }
  } catch (error) {
    logger.error("Error asegurando columna username y usuario admin por defecto", {
      error: error.message,
    })
  }
}

module.exports = { ensureUsernameAndDefaultAdmin }
