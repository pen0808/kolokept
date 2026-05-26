export function sendPasswordResetEmail(email: string, token: string): void {
  const resetUrl = `${process.env.NEXT_PUBLIC_APP_URL || 'http://localhost:3000'}/reset-password?token=${token}`
  console.log('========================================')
  console.log(`Password reset requested for: ${email}`)
  console.log(`Reset URL: ${resetUrl}`)
  console.log('========================================')
}
