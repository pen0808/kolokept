import bcrypt from 'bcryptjs'

export function validatePasswordStrength(password: string): { valid: boolean; message: string } {
  if (password.length < 12) {
    return { valid: false, message: 'Password must be at least 12 characters' }
  }

  const hasUpper = /[A-Z]/.test(password)
  const hasLower = /[a-z]/.test(password)
  const hasDigit = /\d/.test(password)
  const hasSpecial = /[!@#$%^&*()_+\-=\[\]{}|;':",.\/<>?`~]/.test(password)

  const categories = [hasUpper, hasLower, hasDigit, hasSpecial].filter(Boolean).length

  if (categories < 3) {
    return {
      valid: false,
      message: 'Password must include at least 3 of: uppercase, lowercase, numbers, special characters',
    }
  }

  return { valid: true, message: '' }
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12)
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash)
}
