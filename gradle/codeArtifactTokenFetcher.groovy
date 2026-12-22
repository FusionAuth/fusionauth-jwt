/*
 * Copyright (c) 2026, Inversoft Inc., All Rights Reserved
 */
import groovy.json.JsonSlurper

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.time.Instant
import java.time.OffsetDateTime
import java.util.concurrent.TimeUnit

// Lazily fetches a CodeArtifact authorization token. Resolution order:
//   1. CODEARTIFACT_AUTH_TOKEN environment variable (CI)
//   2. Cached token in ~/.cache/code_artifact/<domain>/ if it has more than 30 minutes left
//   3. aws codeartifact get-authorization-token (triggers aws sso login when there is no session)
//
// Apply from settings.gradle. Exposes these so build scripts can use them too:
//   gradle.codeArtifactMavenCentralUrl - pull-through cache of Maven Central, used to resolve dependencies
//   gradle.codeArtifactPublishUrl      - internal repository that packages are published to
//   gradle.codeArtifactCredentials     - call inside a maven { } repository block to authenticate it on first use
//   gradle.codeArtifactToken           - a Provider of the token, valid for both (they share a domain)
//
// Optional Gradle properties:
//   codeArtifactProfile - AWS profile to use (defaults to 'fusionauth-svc')

gradle.ext.codeArtifactMavenCentralUrl = 'https://fusionauth-svc-752443094709.d.codeartifact.us-west-2.amazonaws.com/maven/maven-central-cache/'
gradle.ext.codeArtifactPublishUrl = 'https://fusionauth-svc-752443094709.d.codeartifact.us-west-2.amazonaws.com/maven/fusionauth/'

String codeArtifactHost = new URI(gradle.codeArtifactPublishUrl).host
if (new URI(gradle.codeArtifactMavenCentralUrl).host != codeArtifactHost) {
  throw new GradleException('The CodeArtifact repositories must share a domain so that one token works for both')
}
def matcher = codeArtifactHost =~ /^(.+)-(\d{12})\.d\.codeartifact\.([a-z0-9-]+)\.amazonaws\.com$/
if (!matcher.matches()) {
  throw new GradleException("Unable to parse CodeArtifact domain from [${codeArtifactHost}]")
}
String domain = matcher.group(1)
String domainOwner = matcher.group(2)
String region = matcher.group(3)
String profile = providers.gradleProperty('codeArtifactProfile').orElse('fusionauth-svc').get()
long bufferSeconds = 1800

Path cacheDir = Paths.get(System.getProperty('user.home'), '.cache', 'code_artifact', domain)
Path tokenPath = cacheDir.resolve('token')
Path expirationPath = cacheDir.resolve('token_expiration')

def aws = { List<String> args, boolean inheritIO ->
  List<String> command = ['aws'] + args + ['--region', region, '--profile', profile]
  def builder = new ProcessBuilder(command)
  if (inheritIO) {
    builder.inheritIO()
  }
  def process = builder.start()
  def error = new StringBuilder()
  Thread errorThread = inheritIO ? null : process.consumeProcessErrorStream(error)
  String output = inheritIO ? '' : process.inputStream.text
  if (!process.waitFor(10, TimeUnit.MINUTES)) {
    process.destroyForcibly()
    throw new GradleException("Timed out running ${command.join(' ')}")
  }
  errorThread?.join()
  [command: command, exitCode: process.exitValue(), output: output, error: error.toString().trim()]
}

def readCachedToken = {
  if (!Files.isRegularFile(tokenPath) || !Files.isRegularFile(expirationPath)) {
    logger.info('Cached CodeArtifact token does not exist')
    return null
  }
  long expiration = expirationPath.text.trim() as long
  if (Instant.now().epochSecond >= expiration - bufferSeconds) {
    logger.info('Cached CodeArtifact token is no longer valid')
    return null
  }
  logger.info('Cached CodeArtifact token is valid')
  tokenPath.text.trim()
}

def fetchToken = {
  if (aws(['sts', 'get-caller-identity'], false).exitCode != 0) {
    logger.lifecycle('No AWS session found, running aws sso login. You may be prompted to log in via a browser window.')
    if (aws(['sso', 'login'], true).exitCode != 0) {
      throw new GradleException('aws sso login failed')
    }
  }

  logger.lifecycle("Fetching CodeArtifact token for domain [${domain}]")
  def result = aws(['codeartifact', 'get-authorization-token', '--domain', domain, '--domain-owner', domainOwner, '--output', 'json'], false)
  if (result.exitCode != 0) {
    throw new GradleException("""Unable to fetch CodeArtifact auth token.
  Command:   ${result.command.join(' ')}
  Exit code: ${result.exitCode}
  Domain:    ${domain} (owner [${domainOwner}], region [${region}])
  Profile:   ${profile}
  Stderr:    ${result.error ?: '(empty)'}
  Stdout:    ${result.output?.trim() ?: '(empty)'}""")
  }

  def json = new JsonSlurper().parseText(result.output)
  String token = json.authorizationToken
  long expiration = OffsetDateTime.parse(json.expiration as String).toEpochSecond()
  Files.createDirectories(cacheDir)
  tokenPath.text = token
  expirationPath.text = expiration as String
  token
}

String cachedValue = null
gradle.ext.codeArtifactToken = providers.provider {
  if (cachedValue == null) {
    cachedValue = System.getenv('CODEARTIFACT_AUTH_TOKEN') ?: readCachedToken() ?: fetchToken()
  }
  cachedValue
}

// Repository credentials are plain Strings, so the token is only filled in once Gradle is about to use a repository:
// before a configuration resolves (unless --offline) or when a publish to a Maven repository is going to run. Builds
// that never reach CodeArtifact (clean, help, --offline, publishToMavenLocal from an offline build) don't need AWS.
List<PasswordCredentials> deferredCredentials = []
Object credentialsLock = new Object()
def applyToken = {
  synchronized (credentialsLock) {
    String token = gradle.codeArtifactToken.get()
    deferredCredentials.each { it.password = token }
  }
}

gradle.ext.codeArtifactCredentials = { MavenArtifactRepository repository ->
  repository.credentials { username = 'aws' }
  synchronized (credentialsLock) {
    deferredCredentials << repository.credentials
    if (cachedValue != null) {
      repository.credentials.password = cachedValue
    }
  }
}

gradle.beforeProject { Project project ->
  project.configurations.configureEach { Configuration configuration ->
    configuration.incoming.beforeResolve {
      if (!gradle.startParameter.offline) {
        applyToken()
      }
    }
  }
}

gradle.taskGraph.whenReady { TaskExecutionGraph graph ->
  if (!gradle.startParameter.dryRun && graph.allTasks.any { it instanceof PublishToMavenRepository }) {
    applyToken()
  }
}
