import type { Metadata } from 'next'
import './globals.css'

export const metadata: Metadata = {
  title: 'Kolo Kept',
  description: 'Track your personal savings',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen">{children}</body>
    </html>
  )
}
