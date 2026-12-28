import { Inter } from "next/font/google";
import "./globals.css";
import Nav from "./Nav";
import Tooltip from "./Tooltip";

// Apple devices use San Francisco (the system font) directly. SF Pro may only be
// used on Apple platforms, so other systems get Inter, the closest open font.
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });

export const metadata = {
  title: "MASVS Monitor",
  description: "OWASP MASVS security posture for Sri Lankan fintech apps",
};

export const viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f5f5f7" },
    { media: "(prefers-color-scheme: dark)", color: "#000000" },
  ],
};

// Applies a saved theme before first paint, so there is no flash.
const THEME = `try{var t=localStorage.getItem("theme");if(t)document.documentElement.dataset.theme=t}catch(e){}`;

export default function Layout({ children }) {
  return (
    <html lang="en" className={inter.variable} suppressHydrationWarning>
      <head><script dangerouslySetInnerHTML={{ __html: THEME }} /></head>
      <body>
        <Nav />
        {children}
        <footer className="site-foot">
          <p>MASVS Monitor · Assessed against the OWASP Mobile Application Security Verification Standard.</p>
        </footer>
        <Tooltip />
      </body>
    </html>
  );
}
