import com.wl4g.authguard.sdk.AuthguardAuthnClient;

/** The same token provider serves JDBC and JPA applications. */
class AuthguardWorkloadToken {
  public static void main(String[] args) {
    var client = AuthguardAuthnClient.fromEnvironment();
    var first = client.getAccessToken();
    if (!first.equals(client.getAccessToken())) throw new IllegalStateException("Authguard cache check failed");
    client.invalidateAccessToken(first);
    var next = client.getAccessToken();
    if (first.equals(next)) throw new IllegalStateException("Authguard refresh check failed");
    client.invalidateAccessToken(first);
    if (!next.equals(client.getAccessToken())) throw new IllegalStateException("Authguard conditional invalidation failed");
    System.out.println("AUTHGUARD_SDK_OK java-" + (args.length == 0 ? "jdbc" : args[0]));
  }
}
