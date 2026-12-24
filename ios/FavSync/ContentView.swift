import SwiftUI
import UIKit
import WebKit

private let favSyncDarkColor = Color(red: 11.0 / 255.0, green: 15.0 / 255.0, blue: 22.0 / 255.0)
private let favSyncDarkUIColor = UIColor(red: 11.0 / 255.0, green: 15.0 / 255.0, blue: 22.0 / 255.0, alpha: 1.0)

private func resolveAppURL() -> URL {
    if let raw = Bundle.main.object(forInfoDictionaryKey: "FavSyncURL") as? String,
       let url = URL(string: raw),
       url.scheme == "https" || url.scheme == "http" {
        return url
    }
    return URL(string: "https://favsync-e738c.firebaseapp.com")!
}

struct ContentView: View {
    @State private var isLoading = true
    @State private var loadError: String? = nil
    @State private var reloadToken = UUID()

    private let appURL = resolveAppURL()

    var body: some View {
        ZStack {
            favSyncDarkColor.ignoresSafeArea()

            FavSyncWebView(
                url: appURL,
                reloadToken: reloadToken,
                isLoading: $isLoading,
                loadError: $loadError
            )
            .ignoresSafeArea()

            if isLoading && loadError == nil {
                VStack(spacing: 14) {
                    ProgressView()
                        .progressViewStyle(CircularProgressViewStyle(tint: .white))
                        .scaleEffect(1.2)
                    Text("Connecting to FavSync Cloud…")
                        .font(.subheadline.weight(.medium))
                        .foregroundColor(Color(white: 0.72))
                }
                .padding(24)
                .background(Color(red: 18.0 / 255.0, green: 25.0 / 255.0, blue: 38.0 / 255.0).opacity(0.92))
                .cornerRadius(16)
            }

            if let errorMessage = loadError {
                VStack(spacing: 16) {
                    Image(systemName: "wifi.exclamationmark")
                        .font(.system(size: 38, weight: .semibold))
                        .foregroundColor(.orange)
                    Text("Couldn't Reach FavSync")
                        .font(.headline)
                        .foregroundColor(.white)
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundColor(Color(white: 0.7))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 12)
                    Button {
                        loadError = nil
                        isLoading = true
                        reloadToken = UUID()
                    } label: {
                        Text("Try Again")
                            .font(.subheadline.weight(.semibold))
                            .frame(minWidth: 130)
                            .padding(.vertical, 10)
                            .padding(.horizontal, 18)
                            .background(Color.blue)
                            .foregroundColor(.white)
                            .cornerRadius(10)
                    }
                }
                .padding(24)
                .background(Color(red: 18.0 / 255.0, green: 25.0 / 255.0, blue: 38.0 / 255.0))
                .cornerRadius(18)
                .padding(.horizontal, 28)
            }
        }
    }
}

struct FavSyncWebView: UIViewRepresentable {
    let url: URL
    let reloadToken: UUID
    @Binding var isLoading: Bool
    @Binding var loadError: String?

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        config.allowsInlineMediaPlayback = true
        config.applicationNameForUserAgent = "FavSyncIOS/1.0"

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.isOpaque = false
        webView.backgroundColor = favSyncDarkUIColor
        webView.scrollView.backgroundColor = favSyncDarkUIColor
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.allowsBackForwardNavigationGestures = true

        let refreshControl = UIRefreshControl()
        refreshControl.tintColor = .systemBlue
        refreshControl.addTarget(
            context.coordinator,
            action: #selector(Coordinator.handlePullToRefresh(_:)),
            for: .valueChanged
        )
        webView.scrollView.refreshControl = refreshControl

        context.coordinator.webView = webView
        context.coordinator.lastReloadToken = reloadToken
        webView.load(URLRequest(url: url))
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        if context.coordinator.lastReloadToken != reloadToken {
            context.coordinator.lastReloadToken = reloadToken
            webView.load(URLRequest(url: url))
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        var parent: FavSyncWebView
        weak var webView: WKWebView?
        var lastReloadToken: UUID = UUID()

        private let inAppHosts: Set<String> = [
            "favsync-e738c.firebaseapp.com",
            "favsync-e738c.web.app",
            "localhost",
            "127.0.0.1",
        ]

        init(_ parent: FavSyncWebView) {
            self.parent = parent
        }

        @objc func handlePullToRefresh(_ sender: UIRefreshControl) {
            webView?.reload()
        }

        private func isInAppHost(_ host: String?) -> Bool {
            guard let host = host?.lowercased() else { return false }
            if inAppHosts.contains(host) { return true }
            if host.hasSuffix(".firebaseapp.com") || host.hasSuffix(".web.app") {
                return true
            }
            return false
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            webView.scrollView.refreshControl?.endRefreshing()
            DispatchQueue.main.async {
                self.parent.isLoading = false
                self.parent.loadError = nil
            }
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            handleLoadError(webView, error: error)
        }

        func webView(
            _ webView: WKWebView,
            didFailProvisionalNavigation navigation: WKNavigation!,
            withError error: Error
        ) {
            handleLoadError(webView, error: error)
        }

        private func handleLoadError(_ webView: WKWebView, error: Error) {
            webView.scrollView.refreshControl?.endRefreshing()
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
                return
            }
            DispatchQueue.main.async {
                self.parent.isLoading = false
                self.parent.loadError = error.localizedDescription
            }
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            guard let targetURL = navigationAction.request.url else {
                decisionHandler(.allow)
                return
            }

            if navigationAction.navigationType == .linkActivated && !isInAppHost(targetURL.host) {
                UIApplication.shared.open(targetURL)
                decisionHandler(.cancel)
                return
            }

            decisionHandler(.allow)
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            if let targetURL = navigationAction.request.url {
                if isInAppHost(targetURL.host) {
                    webView.load(navigationAction.request)
                } else {
                    UIApplication.shared.open(targetURL)
                }
            }
            return nil
        }

        private func topViewController() -> UIViewController? {
            guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
                  let root = scene.windows.first(where: { $0.isKeyWindow })?.rootViewController else {
                return nil
            }
            var current = root
            while let presented = current.presentedViewController {
                current = presented
            }
            return current
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptAlertPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping () -> Void
        ) {
            guard let presenter = topViewController() else {
                completionHandler()
                return
            }
            let alert = UIAlertController(title: "FavSync", message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler() })
            presenter.present(alert, animated: true)
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptConfirmPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (Bool) -> Void
        ) {
            guard let presenter = topViewController() else {
                completionHandler(false)
                return
            }
            let alert = UIAlertController(title: "FavSync", message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in completionHandler(false) })
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler(true) })
            presenter.present(alert, animated: true)
        }
    }
}
