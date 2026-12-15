import type { Metadata, Viewport } from "next";
import { Inter_Tight, JetBrains_Mono, Space_Grotesk } from "next/font/google";
import { LanguageProvider } from "@/lib/client/i18n";
import "./globals.css";

const interTight = Inter_Tight({
  variable: "--font-inter-tight",
  subsets: ["latin"],
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-jetbrains-mono",
  subsets: ["latin"],
});

const spaceGrotesk = Space_Grotesk({
  variable: "--font-space-grotesk",
  subsets: ["latin"],
  weight: ["300", "400", "500", "600", "700"],
});

const appUrl = process.env.NEXT_PUBLIC_APP_URL || "http://localhost:3000";

export const metadata: Metadata = {
  metadataBase: new URL(appUrl),
  title: "ZeroTrace | Confidential Self-OSINT Protocol on Terminal 3 TEE",
  description:
    "Autonomous Self-OSINT, Anti-Doxxing Defensive Dorking, and Zero-Exposure Identity Defense running inside Terminal 3 wasm32-wasip2 Trusted Execution Environments.",
  openGraph: {
    title: "ZeroTrace | Confidential Self-OSINT on Terminal 3 TEE",
    description: "Audited privately in @terminal3io Confidential TEE. 0% PII exposed.",
    images: ["/api/og?score=0&grade=A%2B&findings=0&scrubbed=0"],
  },
  twitter: {
    card: "summary_large_image",
    site: "@terminal3io",
  },
};

export const viewport: Viewport = {
  themeColor: "#000000",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="en"
      className={`${interTight.variable} ${jetbrainsMono.variable} ${spaceGrotesk.variable} h-full antialiased`}
    >
      <body className="min-h-full flex flex-col">{children ? <LanguageProvider>{children}</LanguageProvider> : null}</body>
    </html>
  );
}
