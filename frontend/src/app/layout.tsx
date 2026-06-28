import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI-EDR Dashboard",
  description: "Enterprise Endpoint Detection & Response for AI Applications",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="bg-edr-bg text-gray-100 min-h-screen">{children}</body>
    </html>
  );
}
