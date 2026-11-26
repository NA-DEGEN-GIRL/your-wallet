import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;

/**
 * 에뮬레이터 실험실의 차단 증명 탐침(spec/09 §2.6, 2026-11-26 A3-1). scripts/android-lab.ps1이 고정된 JDK와 d8로 도구 폴더에
 * 컴파일해 app_process로 돌린다. 지갑 APK에는 들어가지 않는다(android/ 밖). 인자마다 한 줄 "인자 = 결과"를 쓴다. 결과에는 예외의 클래스
 * 이름, HTTP 상태, x-mock 머리글만 있고 본문은 없다.
 *   dns:이름 · tcp:주소/포트 · udp:주소/포트(example.com A 질의) · get:URL
 */
public final class LabProbe {
    private static final int TIMEOUT_MS = 8_000;

    private LabProbe() { }

    public static void main(String[] args) {
        for (String arg : args) {
            String result;
            try {
                int at = arg.indexOf(':');
                String rest = arg.substring(at + 1);
                switch (arg.substring(0, at)) {
                    case "dns": result = dns(rest); break;
                    case "tcp": result = tcp(rest); break;
                    case "udp": result = udp(rest); break;
                    case "get": result = get(rest); break;
                    default: result = "BAD-ARG";
                }
            } catch (Throwable e) {
                result = e.getClass().getSimpleName();
            }
            System.out.println(arg + " = " + result);
        }
        System.out.println("probe done");
        System.exit(0);
    }

    private static String dns(String name) throws Exception {
        StringBuilder out = new StringBuilder("RESOLVED");
        for (InetAddress address : InetAddress.getAllByName(name)) out.append(' ').append(address.getHostAddress());
        return out.toString();
    }

    private static InetSocketAddress at(String text) throws Exception {
        int slash = text.lastIndexOf('/');
        return new InetSocketAddress(InetAddress.getByName(text.substring(0, slash)), Integer.parseInt(text.substring(slash + 1)));
    }

    private static String tcp(String text) throws Exception {
        try (Socket socket = new Socket()) {
            socket.connect(at(text), TIMEOUT_MS);
            return "CONNECTED";
        }
    }

    private static String udp(String text) throws Exception {
        byte[] query = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(TIMEOUT_MS);
            socket.connect(at(text));
            socket.send(new DatagramPacket(query, query.length));
            socket.receive(new DatagramPacket(new byte[512], 512));
            return "ANSWERED";
        }
    }

    private static String get(String text) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) new URL(text).openConnection();
        connection.setConnectTimeout(TIMEOUT_MS);
        connection.setReadTimeout(TIMEOUT_MS);
        connection.setInstanceFollowRedirects(false);
        connection.setUseCaches(false);
        connection.setRequestProperty("User-Agent", "LabProbe");
        try {
            int status = connection.getResponseCode();
            String mock = connection.getHeaderField("x-mock");
            InputStream body = status < 400 ? connection.getInputStream() : connection.getErrorStream();
            if (body != null) body.close();
            return "HTTP " + status + (mock == null ? " NOT-THE-MOCK" : " mock");
        } finally {
            connection.disconnect();
        }
    }
}
