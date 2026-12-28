import AppKit
import AuthenticationServices

// The helper runs only as a child of the CLI. Its private output pipe carries
// the response back to Go for strict origin, path and token validation.
@main
@MainActor
final class Login: NSObject, NSApplicationDelegate, NSWindowDelegate, ASWebAuthenticationPresentationContextProviding {
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 380, height: 88),
                          styleMask: [.titled, .closable], backing: .buffered, defer: false)
    var session: ASWebAuthenticationSession?

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { window }

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard let url = URL(string: "https://\(CommandLine.arguments[1]).cloudflareaccess.com/warp")
        else { exit(1) }
        window.title = "Usque Login"
        window.delegate = self
        let label = NSTextField(labelWithString: "Complete sign-in in your browser.\nClose this window to cancel.")
        label.alignment = .center
        label.frame = NSRect(x: 12, y: 24, width: 356, height: 40)
        window.contentView?.addSubview(label)
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        let completion: ASWebAuthenticationSession.CompletionHandler = { callback, error in
            guard error == nil, let callback else {
                if (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin { exit(2) }
                exit(1)
            }
            let data = Data(callback.absoluteString.utf8)
            guard data.count <= 65536 else { exit(1) }
            do { try FileHandle.standardOutput.write(contentsOf: data) } catch { exit(1) }
            exit(0)
        }
        if #available(macOS 14.4, *) {
            session = ASWebAuthenticationSession(url: url, callback: .customScheme("com.cloudflare.warp"),
                                                 completionHandler: completion)
        } else {
            session = ASWebAuthenticationSession(url: url, callbackURLScheme: "com.cloudflare.warp",
                                                 completionHandler: completion)
        }
        session?.presentationContextProvider = self
        guard session?.start() == true else { exit(1) }
    }

    func windowWillClose(_ notification: Notification) {
        session?.cancel()
        exit(2)
    }

    static func main() {
        guard CommandLine.arguments.count == 2, isatty(STDOUT_FILENO) == 0,
              CommandLine.arguments[1].range(of: #"^[a-z0-9-]{1,63}$"#, options: .regularExpression) != nil
        else { exit(1) }
        let app = NSApplication.shared
        let login = Login()
        app.delegate = login
        withExtendedLifetime(login) { app.run() }
    }
}
