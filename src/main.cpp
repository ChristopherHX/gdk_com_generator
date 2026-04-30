#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <limits>
#include <optional>
#include <regex>
#include <set>
#include <signal.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/select.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct CommandResult {
    int exitCode = 0;
    bool timedOut = false;
    std::string output;
};

struct ParameterInfo {
    std::string rawDeclaration;
    std::string name;
    std::string rawType;
    std::string direction;
    int pointerDepth = 0;
};

struct ApiFunction {
    std::string headerName;
    std::string name;
    std::string statement;
    std::string rawReturnType = "HRESULT";
    std::vector<ParameterInfo> parameters;
    bool isAsync = false;
    bool isResult = false;
};

struct HeaderParseResult {
    std::string headerName;
    bool syntaxOk = false;
    std::string syntaxOutput;
    std::vector<ApiFunction> functions;
};

struct InterfaceCandidate {
    std::string name;
    std::string stem;
    std::string version;
};

struct ThunkCandidate {
    std::string clsidSymbol;
    std::string iidSymbol;
    int vtableOffset = 0;
    int vtableIndex = 0;
};

struct ThunkInfo {
    std::string functionName;
    bool matched = false;
    bool directJump = false;
    std::string directTarget;
    std::string clsidSymbol;
    std::string iidSymbol;
    std::string interfaceName;
    std::string interfaceStem;
    std::string interfaceVersion;
    std::optional<int> vtableOffset;
    std::optional<int> vtableIndex;
    std::string disassemblySnippet;
    std::vector<ThunkCandidate> candidates;
};

struct MappingEntry {
    ApiFunction function;
    ThunkInfo thunk;
};

struct InterfaceGroup {
    std::string key;
    std::string interfaceName;
    std::string clsidSymbol;
    std::string iidSymbol;
    std::vector<const MappingEntry*> items;
};

struct ClassGroup {
    std::string key;
    std::string className;
    std::vector<const InterfaceGroup*> interfaces;
};

struct Config {
    fs::path includeRoot;
    fs::path libPath;
    fs::path llvmBin;
    fs::path outDir;
};

std::string trim(std::string value) {
    auto isSpace = [](unsigned char ch) { return std::isspace(ch) != 0; };
    value.erase(value.begin(), std::find_if_not(value.begin(), value.end(), isSpace));
    value.erase(std::find_if_not(value.rbegin(), value.rend(), isSpace).base(), value.end());
    return value;
}

bool startsWith(std::string_view value, std::string_view prefix) {
    return value.substr(0, prefix.size()) == prefix;
}

bool endsWith(std::string_view value, std::string_view suffix) {
    if (suffix.size() > value.size()) {
        return false;
    }
    return value.substr(value.size() - suffix.size()) == suffix;
}

std::string shellQuote(const fs::path& path) {
    std::string value = path.string();
    std::string out = "'";
    for (char ch : value) {
        if (ch == '\'') {
            out += "'\\''";
        } else {
            out += ch;
        }
    }
    out += "'";
    return out;
}

std::string shellQuote(const std::string& value) {
    std::string out = "'";
    for (char ch : value) {
        if (ch == '\'') {
            out += "'\\''";
        } else {
            out += ch;
        }
    }
    out += "'";
    return out;
}

std::string toLowerCopy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string guidSymbolFromText(const std::string& guidText) {
    std::smatch match;
    static const std::regex guidRegex(
        R"(\{?([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{12})\}?)");
    if (!std::regex_match(guidText, match, guidRegex)) {
        return "";
    }
    return "_GUID_" + toLowerCopy(match[1].str()) + "_" + toLowerCopy(match[2].str()) + "_" +
           toLowerCopy(match[3].str()) + "_" + toLowerCopy(match[4].str()) + "_" +
           toLowerCopy(match[5].str());
}

std::string interfaceNameFromGuidSymbol(const std::string& guidSymbol) {
    if (guidSymbol.empty()) {
        return "";
    }
    if (startsWith(guidSymbol, "_GUID_")) {
        return "I_" + guidSymbol.substr(std::string("_GUID_").size());
    }
    std::string value = guidSymbol;
    for (char& ch : value) {
        if (!std::isalnum(static_cast<unsigned char>(ch))) {
            ch = '_';
        }
    }
    return "I_" + value;
}

CommandResult runCommand(const std::string& command) {
    CommandResult result;
    std::array<char, 4096> buffer{};
    std::string redirected = command + " 2>&1";
    FILE* pipe = popen(redirected.c_str(), "r");
    if (!pipe) {
        throw std::runtime_error("failed to run command: " + command);
    }
    while (fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) {
        result.output += buffer.data();
    }
    int rc = pclose(pipe);
    if (WIFEXITED(rc)) {
        result.exitCode = WEXITSTATUS(rc);
    } else {
        result.exitCode = rc;
    }
    return result;
}

CommandResult runCommandWithTimeout(const std::string& command,
                                    int timeoutSeconds,
                                    const std::function<void(const std::string&)>& onOutputLine = {}) {
    CommandResult result;
    int pipeFds[2];
    if (pipe(pipeFds) != 0) {
        throw std::runtime_error("failed to create pipe for command: " + command);
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipeFds[0]);
        close(pipeFds[1]);
        throw std::runtime_error("failed to fork for command: " + command);
    }

    if (pid == 0) {
        close(pipeFds[0]);
        dup2(pipeFds[1], STDOUT_FILENO);
        dup2(pipeFds[1], STDERR_FILENO);
        close(pipeFds[1]);
        execl("/bin/sh", "sh", "-c", command.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }

    close(pipeFds[1]);

    std::array<char, 4096> buffer{};
    std::string pendingLine;
    const time_t deadline = time(nullptr) + timeoutSeconds;
    bool pipeOpen = true;

    while (pipeOpen) {
        const time_t now = time(nullptr);
        if (now >= deadline) {
            result.timedOut = true;
            kill(pid, SIGKILL);
            break;
        }

        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(pipeFds[0], &readSet);

        struct timeval tv;
        tv.tv_sec = static_cast<long>(deadline - now);
        tv.tv_usec = 0;

        int ready = select(pipeFds[0] + 1, &readSet, nullptr, nullptr, &tv);
        if (ready < 0) {
            kill(pid, SIGKILL);
            close(pipeFds[0]);
            waitpid(pid, nullptr, 0);
            throw std::runtime_error("failed to monitor command: " + command);
        }
        if (ready == 0) {
            result.timedOut = true;
            kill(pid, SIGKILL);
            break;
        }

        ssize_t bytesRead = read(pipeFds[0], buffer.data(), buffer.size());
        if (bytesRead > 0) {
            result.output.append(buffer.data(), static_cast<size_t>(bytesRead));
            if (onOutputLine) {
                pendingLine.append(buffer.data(), static_cast<size_t>(bytesRead));
                size_t newlinePos = 0;
                while ((newlinePos = pendingLine.find('\n')) != std::string::npos) {
                    std::string line = pendingLine.substr(0, newlinePos);
                    if (!line.empty() && line.back() == '\r') {
                        line.pop_back();
                    }
                    onOutputLine(line);
                    pendingLine.erase(0, newlinePos + 1);
                }
            }
            continue;
        }
        pipeOpen = false;
    }

    close(pipeFds[0]);

    if (onOutputLine && !pendingLine.empty()) {
        if (!pendingLine.empty() && pendingLine.back() == '\r') {
            pendingLine.pop_back();
        }
        onOutputLine(pendingLine);
    }

    int status = 0;
    waitpid(pid, &status, 0);
    if (result.timedOut) {
        result.exitCode = -1;
        return result;
    }
    if (WIFEXITED(status)) {
        result.exitCode = WEXITSTATUS(status);
    } else {
        result.exitCode = status;
    }
    return result;
}

std::string readFile(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("failed to read file: " + path.string());
    }
    std::ostringstream ss;
    ss << input.rdbuf();
    return ss.str();
}

void writeFile(const fs::path& path, const std::string& contents) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary);
    if (!output) {
        throw std::runtime_error("failed to write file: " + path.string());
    }
    output << contents;
}

std::string stripComments(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    bool inLineComment = false;
    bool inBlockComment = false;
    bool inString = false;
    bool inChar = false;
    for (size_t i = 0; i < input.size(); ++i) {
        char ch = input[i];
        char next = (i + 1 < input.size()) ? input[i + 1] : '\0';
        if (inLineComment) {
            if (ch == '\n') {
                inLineComment = false;
                out.push_back(ch);
            }
            continue;
        }
        if (inBlockComment) {
            if (ch == '*' && next == '/') {
                inBlockComment = false;
                ++i;
            }
            continue;
        }
        if (!inString && !inChar && ch == '/' && next == '/') {
            inLineComment = true;
            ++i;
            continue;
        }
        if (!inString && !inChar && ch == '/' && next == '*') {
            inBlockComment = true;
            ++i;
            continue;
        }
        if (ch == '"' && !inChar && (i == 0 || input[i - 1] != '\\')) {
            inString = !inString;
        } else if (ch == '\'' && !inString && (i == 0 || input[i - 1] != '\\')) {
            inChar = !inChar;
        }
        out.push_back(ch);
    }
    return out;
}

std::vector<std::string> splitTopLevel(const std::string& text, char delimiter) {
    std::vector<std::string> parts;
    std::string current;
    int parenDepth = 0;
    int angleDepth = 0;
    for (char ch : text) {
        if (ch == '(') {
            ++parenDepth;
        } else if (ch == ')') {
            --parenDepth;
        } else if (ch == '<') {
            ++angleDepth;
        } else if (ch == '>') {
            angleDepth = std::max(0, angleDepth - 1);
        }

        if (ch == delimiter && parenDepth == 0 && angleDepth == 0) {
            parts.push_back(trim(current));
            current.clear();
            continue;
        }
        current.push_back(ch);
    }
    if (!trim(current).empty()) {
        parts.push_back(trim(current));
    }
    return parts;
}

std::string cleanupWhitespace(const std::string& input) {
    std::string out;
    bool inSpace = false;
    for (char ch : input) {
        if (std::isspace(static_cast<unsigned char>(ch))) {
            if (!inSpace) {
                out.push_back(' ');
                inSpace = true;
            }
        } else {
            out.push_back(ch);
            inSpace = false;
        }
    }
    return trim(out);
}

std::string stripStandaloneSalTokens(std::string value) {
    // Match SAL-style tokens like _In_ or _Out_writes_(...) only when they appear as standalone
    // annotations, not underscore-delimited substrings inside real type names like APP_LOCAL_DEVICE_ID.
    std::string out;
    for (size_t i = 0; i < value.size();) {
        const bool boundaryBefore = (i == 0) || std::isspace(static_cast<unsigned char>(value[i - 1])) || value[i - 1] == '(' || value[i - 1] == ',';
        if (boundaryBefore && value[i] == '_') {
            size_t end = i + 1;
            while (end < value.size() && (std::isalnum(static_cast<unsigned char>(value[end])) || value[end] == '_')) {
                ++end;
            }
            if (end > i + 1 && value[end - 1] == '_') {
                const bool boundaryAfter = end == value.size() || std::isspace(static_cast<unsigned char>(value[end])) || value[end] == '(' || value[end] == ',';
                if (boundaryAfter) {
                    i = end;
                    continue;
                }
            }
        }
        out.push_back(value[i]);
        ++i;
    }
    return out;
}

std::string normalizedDeclaratorPrefix(std::string value) {
    value = stripStandaloneSalTokens(value);
    value = std::regex_replace(value, std::regex(R"(\bconst\b)"), " ");
    value = std::regex_replace(value, std::regex(R"(\bvolatile\b)"), " ");
    value = std::regex_replace(value, std::regex(R"(\bstruct\b)"), " ");
    value = std::regex_replace(value, std::regex(R"(\bclass\b)"), " ");
    value = std::regex_replace(value, std::regex(R"([\*&])"), " ");
    value = std::regex_replace(value, std::regex(R"(\[[^\]]*\])"), " ");
    value = std::regex_replace(value, std::regex(R"(\([^)]*\))"), " ");
    return cleanupWhitespace(value);
}

int pointerDepthFromDeclarator(std::string value) {
    value = stripStandaloneSalTokens(value);
    value = std::regex_replace(value, std::regex(R"(\([^)]*\))"), " ");
    value = std::regex_replace(value, std::regex(R"(\[[^\]]*\])"), " ");
    return static_cast<int>(std::count(value.begin(), value.end(), '*'));
}

std::vector<ParameterInfo> parseParameters(const std::string& parameterList) {
    std::vector<ParameterInfo> parameters;
    if (trim(parameterList).empty() || trim(parameterList) == "void") {
        return parameters;
    }

    std::regex nameRegex(R"(([A-Za-z_][A-Za-z0-9_]*)\s*$)");
    std::regex arrayNameRegex(R"(([A-Za-z_][A-Za-z0-9_]*)\s*((\[[^\]]*\]\s*)+)$)");
    for (const std::string& part : splitTopLevel(parameterList, ',')) {
        if (part.empty()) {
            continue;
        }
        ParameterInfo parameter;
        parameter.rawDeclaration = cleanupWhitespace(part);
        std::smatch match;
        if (std::regex_search(parameter.rawDeclaration, match, arrayNameRegex)) {
            parameter.name = match[1].str();
            parameter.rawType = trim(parameter.rawDeclaration.substr(0, match.position(1))) + match[2].str();
        } else if (std::regex_search(parameter.rawDeclaration, match, nameRegex)) {
            std::string prefix = trim(parameter.rawDeclaration.substr(0, match.position(1)));
            if (normalizedDeclaratorPrefix(prefix).empty()) {
                parameter.name = "arg" + std::to_string(parameters.size());
                parameter.rawType = parameter.rawDeclaration;
                parameter.rawDeclaration += " " + parameter.name;
            } else {
                parameter.name = match[1].str();
                parameter.rawType = prefix;
            }
        } else {
            parameter.name = "arg" + std::to_string(parameters.size());
            parameter.rawType = parameter.rawDeclaration;
            parameter.rawDeclaration += " " + parameter.name;
        }

        if (parameter.rawDeclaration.find("_Inout_") != std::string::npos ||
            parameter.rawDeclaration.find("_Inout") != std::string::npos) {
            parameter.direction = "inout";
        } else if (parameter.rawDeclaration.find("_Out_") != std::string::npos ||
                   parameter.rawDeclaration.find("_Out") != std::string::npos) {
            parameter.direction = "out";
        } else {
            parameter.direction = "in";
        }

        parameter.pointerDepth = pointerDepthFromDeclarator(parameter.rawType);
        parameters.push_back(std::move(parameter));
    }

    return parameters;
}

std::vector<ApiFunction> parseFunctionsFromHeader(const fs::path& headerPath) {
    std::string source = stripComments(readFile(headerPath));
    std::vector<ApiFunction> functions;
    std::string statement;
    int braceDepth = 0;
    int parenDepth = 0;

    auto flushStatement = [&]() {
        std::string normalized = cleanupWhitespace(statement);
        statement.clear();
        size_t stdapiPos = normalized.find("STDAPI ");
        size_t stdapiTypedPos = normalized.find("STDAPI_(");
        size_t signaturePos = std::string::npos;
        if (stdapiPos != std::string::npos) {
            signaturePos = stdapiPos;
        }
        if (stdapiTypedPos != std::string::npos &&
            (signaturePos == std::string::npos || stdapiTypedPos < signaturePos)) {
            signaturePos = stdapiTypedPos;
        }
        if (signaturePos != std::string::npos) {
            normalized = normalized.substr(signaturePos);
        }
        if (!startsWith(normalized, "STDAPI ") && !startsWith(normalized, "STDAPI_(")) {
            return;
        }
        if (normalized.find(" noexc") != std::string::npos) {
            normalized = std::regex_replace(normalized, std::regex(R"(\s+noexcept)"), "");
        }

        ApiFunction fn;
        fn.headerName = headerPath.filename().string();
        size_t signatureStart = 0;
        if (startsWith(normalized, "STDAPI_(")) {
            size_t returnOpen = normalized.find('(');
            size_t returnClose = normalized.find(')', returnOpen);
            if (returnOpen == std::string::npos || returnClose == std::string::npos || returnClose <= returnOpen + 1) {
                return;
            }
            fn.rawReturnType = trim(normalized.substr(returnOpen + 1, returnClose - returnOpen - 1));
            signatureStart = returnClose + 1;
        } else {
            fn.rawReturnType = "HRESULT";
            signatureStart = std::string("STDAPI ").size();
        }

        size_t openParen = normalized.find('(', signatureStart);
        size_t closeParen = normalized.rfind(')');
        if (openParen == std::string::npos || closeParen == std::string::npos || closeParen < openParen) {
            return;
        }
        std::string beforeParen = trim(normalized.substr(signatureStart, openParen - signatureStart));
        size_t spacePos = beforeParen.rfind(' ');
        if (spacePos == std::string::npos) {
            fn.name = trim(beforeParen);
        } else {
            fn.name = trim(beforeParen.substr(spacePos + 1));
        }
        fn.statement = normalized;
        fn.parameters = parseParameters(normalized.substr(openParen + 1, closeParen - openParen - 1));
        fn.isAsync = endsWith(fn.name, "Async");
        fn.isResult = endsWith(fn.name, "Result");
        functions.push_back(std::move(fn));
    };

    for (char ch : source) {
        statement.push_back(ch);
        if (ch == '{') {
            ++braceDepth;
        } else if (ch == '}') {
            braceDepth = std::max(0, braceDepth - 1);
        } else if (ch == '(') {
            ++parenDepth;
        } else if (ch == ')') {
            parenDepth = std::max(0, parenDepth - 1);
        } else if (ch == ';' && braceDepth <= 1 && parenDepth == 0) {
            flushStatement();
        }
    }
    return functions;
}

HeaderParseResult parseHeaderWithSyntaxCheck(const Config& config, const fs::path& headerPath, const fs::path& compatHeader) {
    (void)config;
    (void)compatHeader;
    HeaderParseResult result;
    result.headerName = headerPath.filename().string();
    result.syntaxOk = true;
    result.functions = parseFunctionsFromHeader(headerPath);
    return result;
}

std::vector<fs::path> discoverHeaders(const fs::path& includeRoot) {
    std::vector<fs::path> headers;
    for (const fs::directory_entry& entry : fs::directory_iterator(includeRoot)) {
        if (!entry.is_regular_file()) {
            continue;
        }
        std::string name = entry.path().filename().string();
        if (!endsWith(name, ".h")) {
            continue;
        }
        if (endsWith(name, ".hpp") || name.find("Wrappers") != std::string::npos) {
            continue;
        }
        if (name == "GameInput.h") {
            continue;
        }
        headers.push_back(entry.path());
    }
    std::sort(headers.begin(), headers.end());
    return headers;
}

ThunkInfo inspectThunk(const Config& config,
                       const std::vector<InterfaceCandidate>& candidates,
                       const ApiFunction& function) {
    (void)candidates;
    std::ostringstream command;
    command << shellQuote(std::string("wine"))
            << " " << shellQuote(std::string("GetComInfo.exe"))
            << " " << shellQuote(function.name);

    CommandResult output = runCommandWithTimeout(command.str(), 5);
    ThunkInfo info;
    info.functionName = function.name;
    info.disassemblySnippet = output.output;
    if (output.timedOut) {
        info.disassemblySnippet += "\nerror: timed out while probing export\n";
        return info;
    }
    if (output.output.empty()) {
        return info;
    }

    static const std::regex paddingRegex(
        R"(__padding__(\d+)\s+\{([0-9a-fA-F\-]{36})\}\s+\(\{([0-9a-fA-F\-]{36})\}\s*\+\s*(\d+)\))");
    std::smatch match;
    std::stringstream ss(output.output);
    std::string line;
    while (std::getline(ss, line)) {
        if (!std::regex_search(line, match, paddingRegex)) {
            continue;
        }

        const int printedIndex = std::stoi(match[1].str());
        const int indexedValue = std::stoi(match[4].str());
        const int slot = indexedValue >= 0 ? indexedValue : printedIndex;

        ThunkCandidate candidate;
        candidate.clsidSymbol = guidSymbolFromText(match[2].str());
        candidate.iidSymbol = guidSymbolFromText(match[3].str());
        candidate.vtableIndex = slot;
        candidate.vtableOffset = slot * 8;
        if (!candidate.iidSymbol.empty()) {
            info.candidates.push_back(candidate);
        }
    }

    if (!info.candidates.empty()) {
        info.matched = true;
        const ThunkCandidate& candidate = info.candidates.front();
        info.clsidSymbol = candidate.clsidSymbol;
        info.iidSymbol = candidate.iidSymbol;
        info.vtableIndex = candidate.vtableIndex;
        info.vtableOffset = candidate.vtableOffset;
        info.interfaceName = interfaceNameFromGuidSymbol(candidate.iidSymbol);
    }

    return info;
}

void applyThunkCandidate(ThunkInfo& info, const ThunkCandidate& candidate) {
    info.matched = true;
    info.clsidSymbol = candidate.clsidSymbol;
    info.iidSymbol = candidate.iidSymbol;
    info.vtableIndex = candidate.vtableIndex;
    info.vtableOffset = candidate.vtableOffset;
    info.interfaceName = interfaceNameFromGuidSymbol(candidate.iidSymbol);
}

void resolveAmbiguousThunkMappings(std::vector<MappingEntry>& mappings) {
    std::set<std::tuple<std::string, std::string, int>> exactTriples;
    std::set<std::pair<std::string, std::string>> exactPairs;

    for (const MappingEntry& entry : mappings) {
        if (entry.thunk.candidates.size() != 1) {
            continue;
        }
        const ThunkCandidate& candidate = entry.thunk.candidates.front();
        exactTriples.emplace(candidate.clsidSymbol, candidate.iidSymbol, candidate.vtableIndex);
        exactPairs.emplace(candidate.clsidSymbol, candidate.iidSymbol);
    }

    for (MappingEntry& entry : mappings) {
        if (entry.thunk.candidates.empty()) {
            continue;
        }
        if (entry.thunk.candidates.size() == 1) {
            applyThunkCandidate(entry.thunk, entry.thunk.candidates.front());
            continue;
        }

        const ThunkCandidate* unclaimedByTriple = nullptr;
        const ThunkCandidate* unclaimedByPair = nullptr;
        const ThunkCandidate* claimedByTriple = nullptr;
        const ThunkCandidate* claimedByPair = nullptr;
        for (const ThunkCandidate& candidate : entry.thunk.candidates) {
            const bool tripleClaimed =
                exactTriples.find({candidate.clsidSymbol, candidate.iidSymbol, candidate.vtableIndex}) != exactTriples.end();
            const bool pairClaimed =
                exactPairs.find({candidate.clsidSymbol, candidate.iidSymbol}) != exactPairs.end();

            if (!tripleClaimed && unclaimedByTriple == nullptr) {
                unclaimedByTriple = &candidate;
            }
            if (!pairClaimed && unclaimedByPair == nullptr) {
                unclaimedByPair = &candidate;
            }
            if (tripleClaimed && claimedByTriple == nullptr) {
                claimedByTriple = &candidate;
            }
            if (pairClaimed && claimedByPair == nullptr) {
                claimedByPair = &candidate;
            }
        }

        if (unclaimedByTriple != nullptr) {
            applyThunkCandidate(entry.thunk, *unclaimedByTriple);
        } else if (unclaimedByPair != nullptr) {
            applyThunkCandidate(entry.thunk, *unclaimedByPair);
        } else if (claimedByTriple != nullptr) {
            applyThunkCandidate(entry.thunk, *claimedByTriple);
        } else if (claimedByPair != nullptr) {
            applyThunkCandidate(entry.thunk, *claimedByPair);
        } else {
            applyThunkCandidate(entry.thunk, entry.thunk.candidates.front());
        }
    }
}

std::unordered_map<std::string, ThunkInfo> inspectThunksBatch(
    const Config& config,
    const std::vector<InterfaceCandidate>& candidates,
    const std::vector<ApiFunction>& functions) {
    (void)config;
    (void)candidates;

    std::unordered_map<std::string, ThunkInfo> infos;
    infos.reserve(functions.size());
    if (functions.empty()) {
        return infos;
    }

    constexpr size_t kBatchSize = 32;
    static const std::regex beginRegex(R"(@@BEGIN@@\s+(.+))");
    static const std::regex endRegex(R"(@@END@@\s+(.+))");
    static const std::regex legacyStartRegex(R"(([^:]+): start)");
    static const std::regex paddingRegex(
        R"(__padding__(\d+)\s+\{([0-9a-fA-F\-]{36})\}\s+\(\{([0-9a-fA-F\-]{36})\}\s*\+\s*(\d+)\))");

    for (size_t batchStart = 0; batchStart < functions.size(); batchStart += kBatchSize) {
        const size_t batchEnd = std::min(functions.size(), batchStart + kBatchSize);
        std::cerr << "probing batch " << (batchStart + 1) << "-" << batchEnd
                  << "/" << functions.size() << ": "
                  << functions[batchStart].name << " .. "
                  << functions[batchEnd - 1].name << "\n";
        std::ostringstream command;
        command << shellQuote(std::string("wine"))
                << " " << shellQuote(std::string("GetComInfo.exe"));
        for (size_t i = batchStart; i < batchEnd; ++i) {
            command << " " << shellQuote(functions[i].name);
            infos[functions[i].name].functionName = functions[i].name;
        }

        std::string currentName;
        std::ostringstream currentOutput;
        size_t batchMatched = 0;
        size_t batchMissed = 0;
        size_t batchCompleted = 0;
        auto finalizeCurrent = [&]() {
            if (currentName.empty()) {
                return;
            }
            ThunkInfo parsed;
            parsed.functionName = currentName;
            parsed.disassemblySnippet = currentOutput.str();

            std::smatch localMatch;
            std::stringstream localSs(parsed.disassemblySnippet);
            std::string localLine;
            while (std::getline(localSs, localLine)) {
                if (!std::regex_search(localLine, localMatch, paddingRegex)) {
                    continue;
                }
                const int printedIndex = std::stoi(localMatch[1].str());
                const int indexedValue = std::stoi(localMatch[4].str());
                const int slot = indexedValue >= 0 ? indexedValue : printedIndex;
                ThunkCandidate candidate;
                candidate.clsidSymbol = guidSymbolFromText(localMatch[2].str());
                candidate.iidSymbol = guidSymbolFromText(localMatch[3].str());
                candidate.vtableIndex = slot;
                candidate.vtableOffset = slot * 8;
                if (!candidate.iidSymbol.empty()) {
                    parsed.candidates.push_back(candidate);
                }
            }
            if (!parsed.candidates.empty()) {
                applyThunkCandidate(parsed, parsed.candidates.front());
            }
            infos[currentName] = std::move(parsed);
            ++batchCompleted;
            if (infos[currentName].matched) {
                ++batchMatched;
            } else {
                ++batchMissed;
            }
            std::cerr << "batch progress " << (batchStart + 1) << "-" << batchEnd
                      << "/" << functions.size() << ": completed=" << batchCompleted
                      << "/" << (batchEnd - batchStart) << " matched=" << batchMatched
                      << " missed=" << batchMissed << "\n";
            currentName.clear();
            currentOutput.str("");
            currentOutput.clear();
        };

        auto processLine = [&](std::string line) {
            line = trim(std::move(line));
            std::smatch match;
            if (std::regex_match(line, match, beginRegex)) {
                finalizeCurrent();
                currentName = trim(match[1].str());
                return;
            }
            if (std::regex_match(line, match, endRegex)) {
                const std::string endName = trim(match[1].str());
                if (!currentName.empty() && currentName == endName) {
                    finalizeCurrent();
                }
                else if (!currentName.empty()) {
                    finalizeCurrent();
                }
                return;
            }
            if (std::regex_match(line, match, legacyStartRegex)) {
                finalizeCurrent();
                currentName = trim(match[1].str());
                return;
            }
            if (!currentName.empty()) {
                currentOutput << line << "\n";
            }
        };

        CommandResult output = runCommandWithTimeout(command.str(), 20, processLine);
        if (output.timedOut) {
            for (size_t i = batchStart; i < batchEnd; ++i) {
                ThunkInfo& info = infos[functions[i].name];
                if (info.disassemblySnippet.empty()) {
                    info.disassemblySnippet = "error: timed out while probing export batch\n";
                }
            }
            std::cerr << "batch timeout " << (batchStart + 1) << "-" << batchEnd
                      << "/" << functions.size() << ": completed=" << batchCompleted
                      << "/" << (batchEnd - batchStart) << " matched=" << batchMatched
                      << " missed=" << batchMissed << "\n";
            continue;
        }
        finalizeCurrent();

        for (size_t i = batchStart; i < batchEnd; ++i) {
            ThunkInfo& info = infos[functions[i].name];
            if (info.disassemblySnippet.empty()) {
                info.disassemblySnippet = output.output;
            }
            if (!info.matched && info.functionName == functions[i].name && info.disassemblySnippet == output.output) {
                ++batchMissed;
            }
        }
        std::cerr << "batch result " << (batchStart + 1) << "-" << batchEnd
                  << "/" << functions.size() << ": matched=" << batchMatched
                  << " missed=" << batchMissed << "\n";
    }

    return infos;
}

std::string jsonEscape(const std::string& input) {
    std::ostringstream out;
    for (char ch : input) {
        switch (ch) {
            case '\\': out << "\\\\"; break;
            case '"': out << "\\\""; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (static_cast<unsigned char>(ch) < 0x20) {
                    out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<int>(static_cast<unsigned char>(ch)) << std::dec;
                } else {
                    out << ch;
                }
                break;
        }
    }
    return out.str();
}

std::string buildManifestJson(const std::vector<HeaderParseResult>& headers,
                              const std::vector<MappingEntry>& mappings) {
    std::ostringstream out;
    out << "{\n";
    out << "  \"headers\": [\n";
    for (size_t i = 0; i < headers.size(); ++i) {
        const HeaderParseResult& header = headers[i];
        out << "    {\n";
        out << "      \"name\": \"" << jsonEscape(header.headerName) << "\",\n";
        out << "      \"syntax_ok\": " << (header.syntaxOk ? "true" : "false") << ",\n";
        out << "      \"function_count\": " << header.functions.size() << "\n";
        out << "    }" << (i + 1 == headers.size() ? "\n" : ",\n");
    }
    out << "  ],\n";
    out << "  \"mappings\": [\n";
    for (size_t i = 0; i < mappings.size(); ++i) {
        const MappingEntry& entry = mappings[i];
        out << "    {\n";
        out << "      \"function\": \"" << jsonEscape(entry.function.name) << "\",\n";
        out << "      \"header\": \"" << jsonEscape(entry.function.headerName) << "\",\n";
        out << "      \"async\": " << (entry.function.isAsync ? "true" : "false") << ",\n";
        out << "      \"result\": " << (entry.function.isResult ? "true" : "false") << ",\n";
        out << "      \"matched\": " << (entry.thunk.matched ? "true" : "false") << ",\n";
        out << "      \"direct_jump\": " << (entry.thunk.directJump ? "true" : "false") << ",\n";
        out << "      \"direct_target\": \"" << jsonEscape(entry.thunk.directTarget) << "\",\n";
        out << "      \"clsid\": \"" << jsonEscape(entry.thunk.clsidSymbol) << "\",\n";
        out << "      \"iid\": \"" << jsonEscape(entry.thunk.iidSymbol) << "\",\n";
        out << "      \"interface\": \"" << jsonEscape(entry.thunk.interfaceName) << "\",\n";
        out << "      \"vtable_offset\": ";
        if (entry.thunk.vtableOffset.has_value()) {
            out << *entry.thunk.vtableOffset;
        } else {
            out << "null";
        }
        out << ",\n";
        out << "      \"vtable_index\": ";
        if (entry.thunk.vtableIndex.has_value()) {
            out << *entry.thunk.vtableIndex;
        } else {
            out << "null";
        }
        out << "\n";
        out << "    }" << (i + 1 == mappings.size() ? "\n" : ",\n");
    }
    out << "  ]\n";
    out << "}\n";
    return out.str();
}

std::string effectiveParameterName(const ParameterInfo& parameter) {
    if (!startsWith(parameter.name, "arg")) {
        return parameter.name;
    }
    std::smatch match;
    if (std::regex_search(parameter.rawDeclaration, match,
                          std::regex(R"(([A-Za-z_][A-Za-z0-9_]*)\s*((\[[^\]]*\]\s*)+)$)"))) {
        return match[1].str();
    }
    if (std::regex_search(parameter.rawDeclaration, match,
                          std::regex(R"(([A-Za-z_][A-Za-z0-9_]*)\s*$)"))) {
        return match[1].str();
    }
    return parameter.name;
}

std::string parameterNamesForCall(const ApiFunction& fn) {
    std::ostringstream out;
    for (size_t i = 0; i < fn.parameters.size(); ++i) {
        if (i != 0) {
            out << ", ";
        }
        out << effectiveParameterName(fn.parameters[i]);
    }
    return out.str();
}

std::string parameterDeclarations(const ApiFunction& fn) {
    std::ostringstream out;
    for (size_t i = 0; i < fn.parameters.size(); ++i) {
        if (i != 0) {
            out << ", ";
        }
        out << fn.parameters[i].rawDeclaration;
    }
    return out.str();
}

std::string functionReturnType(const ApiFunction& fn) {
    return fn.rawReturnType.empty() ? "HRESULT" : fn.rawReturnType;
}

bool functionReturnsVoid(const ApiFunction& fn) {
    return functionReturnType(fn) == "void";
}

bool functionReturnsHresult(const ApiFunction& fn) {
    return functionReturnType(fn) == "HRESULT";
}

std::string sanitizeIdentifier(std::string value) {
    for (char& ch : value) {
        if (!std::isalnum(static_cast<unsigned char>(ch))) {
            ch = '_';
        }
    }
    return value;
}

std::string interfaceGroupKey(const MappingEntry& entry) {
    if (!entry.thunk.clsidSymbol.empty()) {
        return "clsid:" + entry.thunk.clsidSymbol;
    }
    if (!entry.thunk.iidSymbol.empty()) {
        return "iid:" + entry.thunk.iidSymbol;
    }
    if (!entry.thunk.interfaceName.empty()) {
        return "iface:" + entry.thunk.interfaceName;
    }
    if (!entry.thunk.interfaceStem.empty()) {
        return "stem:" + entry.thunk.interfaceStem;
    }
    return "iface:";
}

std::string preferredGuidSymbol(const MappingEntry& entry) {
    if (!entry.thunk.iidSymbol.empty()) {
        return entry.thunk.iidSymbol;
    }
    return entry.thunk.clsidSymbol;
}

void sortGroupItems(InterfaceGroup& group) {
    std::sort(group.items.begin(), group.items.end(), [](const MappingEntry* lhs, const MappingEntry* rhs) {
        const int lhsIndex = lhs->thunk.vtableIndex.value_or(0);
        const int rhsIndex = rhs->thunk.vtableIndex.value_or(0);
        if (lhsIndex != rhsIndex) {
            return lhsIndex < rhsIndex;
        }
        if (lhs->thunk.interfaceName != rhs->thunk.interfaceName) {
            return lhs->thunk.interfaceName < rhs->thunk.interfaceName;
        }
        return lhs->function.name < rhs->function.name;
    });
}

bool groupHasSlotConflict(const InterfaceGroup& group, const std::vector<const MappingEntry*>& items) {
    for (const MappingEntry* existing : group.items) {
        for (const MappingEntry* item : items) {
            if (existing->thunk.vtableIndex != item->thunk.vtableIndex) {
                continue;
            }
            if (existing->function.name != item->function.name) {
                return true;
            }
        }
    }
    return false;
}

int groupPaddingCost(const InterfaceGroup& group) {
    if (group.items.empty()) {
        return 0;
    }
    int maxSlot = 3;
    std::set<int> occupiedSlots;
    for (const MappingEntry* item : group.items) {
        const int slot = item->thunk.vtableIndex.value_or(3);
        maxSlot = std::max(maxSlot, slot);
        occupiedSlots.insert(slot);
    }
    return (maxSlot - 2) - static_cast<int>(occupiedSlots.size());
}

std::map<const InterfaceGroup*, std::vector<std::string>>
computeAssignedGuidSymbols(const std::vector<InterfaceGroup>& groups) {
    std::map<std::string, std::vector<const InterfaceGroup*>> ownersByGuid;
    for (const InterfaceGroup& group : groups) {
        std::set<std::string> seenInGroup;
        for (const MappingEntry* item : group.items) {
            const std::string guidSymbol = preferredGuidSymbol(*item);
            if (!guidSymbol.empty() && seenInGroup.insert(guidSymbol).second) {
                ownersByGuid[guidSymbol].push_back(&group);
            }
        }
    }

    std::map<const InterfaceGroup*, std::vector<std::string>> assigned;
    for (const auto& [guidSymbol, owners] : ownersByGuid) {
        const InterfaceGroup* best = nullptr;
        int bestCount = -1;
        int bestSize = -1;
        int bestPadding = std::numeric_limits<int>::max();

        for (const InterfaceGroup* owner : owners) {
            int count = 0;
            for (const MappingEntry* item : owner->items) {
                if (preferredGuidSymbol(*item) == guidSymbol) {
                    ++count;
                }
            }
            const int size = static_cast<int>(owner->items.size());
            const int padding = groupPaddingCost(*owner);
            if (count > bestCount ||
                (count == bestCount && size > bestSize) ||
                (count == bestCount && size == bestSize && padding < bestPadding)) {
                best = owner;
                bestCount = count;
                bestSize = size;
                bestPadding = padding;
            }
        }

        if (best != nullptr) {
            assigned[best].push_back(guidSymbol);
        }
    }

    for (auto& [_, guidSymbols] : assigned) {
        std::sort(guidSymbols.begin(), guidSymbols.end());
    }
    return assigned;
}

std::map<const InterfaceGroup*, std::vector<std::string>>
computeIdlGuidSymbols(const std::vector<InterfaceGroup>& groups) {
    std::map<const InterfaceGroup*, std::vector<std::string>> idlGuids = computeAssignedGuidSymbols(groups);

    for (const InterfaceGroup& group : groups) {
        std::set<std::string> localDistinctGuids;
        for (const MappingEntry* item : group.items) {
            const std::string guidSymbol = preferredGuidSymbol(*item);
            if (!guidSymbol.empty()) {
                localDistinctGuids.insert(guidSymbol);
            }
        }

        if (localDistinctGuids.size() < 2) {
            continue;
        }

        std::vector<std::string>& groupGuids = idlGuids[&group];
        for (const std::string& guidSymbol : localDistinctGuids) {
            if (std::find(groupGuids.begin(), groupGuids.end(), guidSymbol) == groupGuids.end()) {
                groupGuids.push_back(guidSymbol);
            }
        }
        std::sort(groupGuids.begin(), groupGuids.end());
    }

    return idlGuids;
}

std::string interfaceGuidAliasName(const InterfaceGroup& group, size_t aliasIndex) {
    return group.interfaceName + "_GuidAlias_" + std::to_string(aliasIndex);
}

std::string interfaceGuidConstantName(const InterfaceGroup& group, size_t aliasIndex) {
    if (aliasIndex == 0) {
        return "kIid_" + sanitizeIdentifier(group.interfaceName);
    }
    return "kIid_" + sanitizeIdentifier(interfaceGuidAliasName(group, aliasIndex));
}

void rebalanceSparseGroups(std::vector<InterfaceGroup>& groups) {
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t sourceIndex = 0; sourceIndex < groups.size() && !changed; ++sourceIndex) {
            InterfaceGroup& source = groups[sourceIndex];
            if (source.items.size() < 2) {
                continue;
            }

            sortGroupItems(source);
            for (size_t splitIndex = 0; splitIndex + 1 < source.items.size() && !changed; ++splitIndex) {
                const int leftSlot = source.items[splitIndex]->thunk.vtableIndex.value_or(3);
                const int rightSlot = source.items[splitIndex + 1]->thunk.vtableIndex.value_or(3);
                if (rightSlot - leftSlot <= 1) {
                    continue;
                }

                std::vector<const MappingEntry*> head(source.items.begin(), source.items.begin() + static_cast<std::ptrdiff_t>(splitIndex + 1));
                std::vector<const MappingEntry*> tail(source.items.begin() + static_cast<std::ptrdiff_t>(splitIndex + 1), source.items.end());

                InterfaceGroup headGroup = source;
                headGroup.items = head;
                sortGroupItems(headGroup);

                for (size_t targetIndex = 0; targetIndex < groups.size() && !changed; ++targetIndex) {
                    if (sourceIndex == targetIndex) {
                        continue;
                    }

                    InterfaceGroup& target = groups[targetIndex];
                    const bool relatedByClass = !source.clsidSymbol.empty() && source.clsidSymbol == target.clsidSymbol;
                    const bool relatedByInterface = source.interfaceName == target.interfaceName;
                    if ((!relatedByClass && !relatedByInterface) || groupHasSlotConflict(target, tail)) {
                        continue;
                    }

                    InterfaceGroup mergedTarget = target;
                    mergedTarget.items.insert(mergedTarget.items.end(), tail.begin(), tail.end());
                    sortGroupItems(mergedTarget);

                    const int oldCost = groupPaddingCost(source) + groupPaddingCost(target);
                    const int newCost = groupPaddingCost(headGroup) + groupPaddingCost(mergedTarget);
                    if (newCost >= oldCost) {
                        continue;
                    }

                    source.items = std::move(head);
                    sortGroupItems(source);
                    target.items.insert(target.items.end(), tail.begin(), tail.end());
                    sortGroupItems(target);
                    changed = true;
                }
            }
        }
    }
}

std::vector<InterfaceGroup> buildInterfaceGroups(const std::vector<MappingEntry>& mappings) {
    struct NamedBucket {
        std::string interfaceName;
        std::map<std::string, size_t> interfaceNameCounts;
        std::vector<const MappingEntry*> items;
    };

    std::map<std::string, NamedBucket> grouped;
    for (const MappingEntry& entry : mappings) {
        if(!entry.thunk.vtableIndex.has_value()) {
            continue;
        }
        std::string interfaceName = entry.thunk.interfaceName;
        if(interfaceName.empty()) {
            interfaceName = entry.thunk.clsidSymbol;
        }

        NamedBucket& state = grouped[interfaceGroupKey(entry)];
        state.interfaceNameCounts[interfaceName] += 1;
        if (state.interfaceName.empty()) {
            state.interfaceName = interfaceName;
        } else {
            const size_t currentCount = state.interfaceNameCounts[state.interfaceName];
            const size_t candidateCount = state.interfaceNameCounts[interfaceName];
            if (candidateCount > currentCount ||
                (candidateCount == currentCount && interfaceName < state.interfaceName)) {
                state.interfaceName = interfaceName;
            }
        }
        state.items.push_back(&entry);
    }

    std::vector<InterfaceGroup> groups;
    for (auto& [key, state] : grouped) {
        std::sort(state.items.begin(), state.items.end(), [](const MappingEntry* lhs, const MappingEntry* rhs) {
            const int lhsIndex = lhs->thunk.vtableIndex.value_or(0);
            const int rhsIndex = rhs->thunk.vtableIndex.value_or(0);
            if (lhsIndex != rhsIndex) {
                return lhsIndex < rhsIndex;
            }
            if (lhs->thunk.interfaceName != rhs->thunk.interfaceName) {
                return lhs->thunk.interfaceName < rhs->thunk.interfaceName;
            }
            return lhs->function.name < rhs->function.name;
        });

        for (const MappingEntry* item : state.items) {
            bool placed = false;
            for (InterfaceGroup& group : groups) {
                if (group.key != key) {
                    continue;
                }

                if (groupHasSlotConflict(group, {item})) {
                    continue;
                }

                if (group.clsidSymbol.empty() && !item->thunk.clsidSymbol.empty()) {
                    group.clsidSymbol = item->thunk.clsidSymbol;
                }
                if (group.iidSymbol.empty() && !item->thunk.iidSymbol.empty()) {
                    group.iidSymbol = item->thunk.iidSymbol;
                }
                group.items.push_back(item);
                placed = true;
                break;
            }
            if (placed) {
                continue;
            }

            InterfaceGroup group;
            group.key = key;
            group.interfaceName = state.interfaceName;
            group.clsidSymbol = item->thunk.clsidSymbol;
            group.iidSymbol = item->thunk.iidSymbol;
            group.items.push_back(item);
            groups.push_back(std::move(group));
        }
    }

    rebalanceSparseGroups(groups);

    std::sort(groups.begin(), groups.end(), [](const InterfaceGroup& lhs, const InterfaceGroup& rhs) {
        if (lhs.interfaceName != rhs.interfaceName) {
            return lhs.interfaceName < rhs.interfaceName;
        }
        const int lhsSlot = lhs.items.empty() ? 0 : lhs.items.front()->thunk.vtableIndex.value_or(0);
        const int rhsSlot = rhs.items.empty() ? 0 : rhs.items.front()->thunk.vtableIndex.value_or(0);
        return lhsSlot < rhsSlot;
    });

    auto uniqueSuffixForKey = [](const std::string& key) {
        return std::string("_") + sanitizeIdentifier(key);
    };

    std::map<std::string, size_t> nameCounts;
    for (const InterfaceGroup& group : groups) {
        nameCounts[group.interfaceName] += 1;
    }
    std::map<std::string, size_t> nameOrdinals;
    for (InterfaceGroup& group : groups) {
        if (nameCounts[group.interfaceName] > 1) {
            const size_t ordinal = nameOrdinals[group.interfaceName]++;
            group.interfaceName += uniqueSuffixForKey(group.key + "_" + std::to_string(ordinal));
        }
    }
    return groups;
}

std::string interfaceFieldName(const InterfaceGroup& group) {
    return "as_" + sanitizeIdentifier(group.interfaceName);
}

std::string classGroupName(const std::string& key) {
    return sanitizeIdentifier(key) + "_Class";
}

std::string classGuidConstantName(const ClassGroup& cls) {
    return "k" + sanitizeIdentifier(cls.className) + "Clsid";
}

std::string effectiveClassGuidSymbol(const ClassGroup& cls) {
    for (const InterfaceGroup* group : cls.interfaces) {
        if (!group->clsidSymbol.empty()) {
            return group->clsidSymbol;
        }
        for (const MappingEntry* item : group->items) {
            if (!item->thunk.clsidSymbol.empty()) {
                return item->thunk.clsidSymbol;
            }
        }
    }
    return "";
}

std::string effectiveInterfaceGuidSymbol(const InterfaceGroup& group, const ClassGroup* cls = nullptr) {
    if (!group.iidSymbol.empty()) {
        return group.iidSymbol;
    }
    if (cls != nullptr && cls->interfaces.size() == 1) {
        return group.clsidSymbol;
    }
    return "";
}

std::string effectiveStandaloneInterfaceGuidSymbol(const InterfaceGroup& group,
                                                   const std::vector<InterfaceGroup>& groups) {
    if (!group.iidSymbol.empty()) {
        return group.iidSymbol;
    }
    if (group.clsidSymbol.empty()) {
        return "";
    }
    for (const InterfaceGroup& candidate : groups) {
        if (&candidate == &group) {
            continue;
        }
        if (candidate.iidSymbol == group.clsidSymbol) {
            return "";
        }
    }
    return group.clsidSymbol;
}

std::vector<ClassGroup> buildClassGroups(const std::vector<InterfaceGroup>& interfaceGroups) {
    struct DisjointSet {
        std::vector<size_t> parent;

        explicit DisjointSet(size_t size) : parent(size) {
            for (size_t i = 0; i < size; ++i) {
                parent[i] = i;
            }
        }

        size_t find(size_t value) {
            if (parent[value] != value) {
                parent[value] = find(parent[value]);
            }
            return parent[value];
        }

        void unite(size_t lhs, size_t rhs) {
            lhs = find(lhs);
            rhs = find(rhs);
            if (lhs != rhs) {
                parent[rhs] = lhs;
            }
        }
    };

    std::vector<std::set<std::string>> clsidsByGroup(interfaceGroups.size());
    for (size_t i = 0; i < interfaceGroups.size(); ++i) {
        for (const MappingEntry* item : interfaceGroups[i].items) {
            if (!item->thunk.clsidSymbol.empty()) {
                clsidsByGroup[i].insert(item->thunk.clsidSymbol);
            }
        }
    }

    DisjointSet dsu(interfaceGroups.size());
    for (size_t i = 0; i < interfaceGroups.size(); ++i) {
        for (size_t j = i + 1; j < interfaceGroups.size(); ++j) {
            bool shouldMerge = interfaceGroups[i].key == interfaceGroups[j].key;
            if (!shouldMerge && !clsidsByGroup[i].empty() && !clsidsByGroup[j].empty()) {
                for (const std::string& clsid : clsidsByGroup[i]) {
                    if (clsidsByGroup[j].find(clsid) != clsidsByGroup[j].end()) {
                        shouldMerge = true;
                        break;
                    }
                }
            }
            if (shouldMerge) {
                dsu.unite(i, j);
            }
        }
    }

    std::map<size_t, ClassGroup> grouped;
    for (size_t i = 0; i < interfaceGroups.size(); ++i) {
        size_t root = dsu.find(i);
        ClassGroup& cls = grouped[root];
        cls.interfaces.push_back(&interfaceGroups[i]);
    }

    std::vector<ClassGroup> classes;
    for (auto& [_, cls] : grouped) {
        std::sort(cls.interfaces.begin(), cls.interfaces.end(), [](const InterfaceGroup* lhs, const InterfaceGroup* rhs) {
            if (lhs->interfaceName != rhs->interfaceName) {
                return lhs->interfaceName < rhs->interfaceName;
            }
            const int lhsSlot = lhs->items.empty() ? 0 : lhs->items.front()->thunk.vtableIndex.value_or(0);
            const int rhsSlot = rhs->items.empty() ? 0 : rhs->items.front()->thunk.vtableIndex.value_or(0);
            return lhsSlot < rhsSlot;
        });
        cls.key = cls.interfaces.front()->key;
        cls.className = classGroupName(cls.interfaces.front()->key);
        classes.push_back(std::move(cls));
    }

    std::sort(classes.begin(), classes.end(), [](const ClassGroup& lhs, const ClassGroup& rhs) {
        return lhs.className < rhs.className;
    });
    return classes;
}

int groupMinSlot(const InterfaceGroup& group) {
    if (group.items.empty()) {
        return 3;
    }
    return group.items.front()->thunk.vtableIndex.value_or(3);
}

int groupMaxSlot(const InterfaceGroup& group) {
    int maxSlot = 2;
    for (const MappingEntry* item : group.items) {
        maxSlot = std::max(maxSlot, item->thunk.vtableIndex.value_or(3));
    }
    return maxSlot;
}

std::map<const InterfaceGroup*, const InterfaceGroup*>
buildInterfaceInheritanceMap(const std::vector<ClassGroup>& classes) {
    std::map<const InterfaceGroup*, const InterfaceGroup*> parents;
    for (const ClassGroup& cls : classes) {
        for (const InterfaceGroup* group : cls.interfaces) {
            const InterfaceGroup* bestParent = nullptr;
            const int minSlot = groupMinSlot(*group);
            int bestMaxSlot = 2;
            for (const InterfaceGroup* candidate : cls.interfaces) {
                if (candidate == group) {
                    continue;
                }
                const int candidateMaxSlot = groupMaxSlot(*candidate);
                if (candidateMaxSlot >= minSlot) {
                    continue;
                }
                if (candidateMaxSlot > bestMaxSlot) {
                    bestParent = candidate;
                    bestMaxSlot = candidateMaxSlot;
                }
            }
            parents[group] = bestParent;
        }
    }
    return parents;
}

std::vector<const MappingEntry*> buildExpandedInterfaceItems(
    const InterfaceGroup& group,
    const std::map<const InterfaceGroup*, const InterfaceGroup*>& inheritance,
    std::map<const InterfaceGroup*, std::vector<const MappingEntry*>>& cache) {
    auto cached = cache.find(&group);
    if (cached != cache.end()) {
        return cached->second;
    }

    std::vector<const MappingEntry*> items;
    auto parentIt = inheritance.find(&group);
    if (parentIt != inheritance.end() && parentIt->second != nullptr) {
        items = buildExpandedInterfaceItems(*parentIt->second, inheritance, cache);
    }
    items.insert(items.end(), group.items.begin(), group.items.end());
    std::sort(items.begin(), items.end(), [](const MappingEntry* lhs, const MappingEntry* rhs) {
        const int lhsIndex = lhs->thunk.vtableIndex.value_or(0);
        const int rhsIndex = rhs->thunk.vtableIndex.value_or(0);
        if (lhsIndex != rhsIndex) {
            return lhsIndex < rhsIndex;
        }
        return lhs->function.name < rhs->function.name;
    });
    cache[&group] = items;
    return items;
}

std::optional<std::string> guidInitializerFromSymbol(const std::string& guidSymbol) {
    std::smatch guidMatch;
    if (!std::regex_match(guidSymbol, guidMatch,
                          std::regex(R"(_GUID_([0-9a-fA-F]{8})_([0-9a-fA-F]{4})_([0-9a-fA-F]{4})_([0-9a-fA-F]{4})_([0-9a-fA-F]{12}))"))) {
        return std::nullopt;
    }

    const std::string tail = guidMatch[4].str() + guidMatch[5].str();
    std::ostringstream out;
    out << "{0x" << guidMatch[1].str()
        << ", 0x" << guidMatch[2].str()
        << ", 0x" << guidMatch[3].str()
        << ", {";
    for (size_t i = 0; i < tail.size(); i += 2) {
        if (i != 0) {
            out << ", ";
        }
        out << "0x" << tail.substr(i, 2);
    }
    out << "}}";
    return out.str();
}

std::string guidTextFromSymbol(const std::string& guidSymbol) {
    std::smatch guidMatch;
    if (!std::regex_match(guidSymbol, guidMatch,
                          std::regex(R"(_GUID_([0-9a-fA-F]{8})_([0-9a-fA-F]{4})_([0-9a-fA-F]{4})_([0-9a-fA-F]{4})_([0-9a-fA-F]{12}))"))) {
        return "00000000-0000-0000-0000-000000000000";
    }
    return guidMatch[1].str() + "-" + guidMatch[2].str() + "-" + guidMatch[3].str() + "-" +
           guidMatch[4].str() + "-" + guidMatch[5].str();
}

struct LocalGuidSegment {
    std::string guidSymbol;
    std::vector<const MappingEntry*> items;
};

std::vector<LocalGuidSegment> buildLocalGuidSegments(const InterfaceGroup& group) {
    std::map<std::string, std::vector<const MappingEntry*>> grouped;
    for (const MappingEntry* item : group.items) {
        const std::string guidSymbol = preferredGuidSymbol(*item);
        grouped[guidSymbol].push_back(item);
    }

    std::vector<LocalGuidSegment> segments;
    for (auto& [guidSymbol, items] : grouped) {
        std::sort(items.begin(), items.end(), [](const MappingEntry* lhs, const MappingEntry* rhs) {
            const int lhsIndex = lhs->thunk.vtableIndex.value_or(0);
            const int rhsIndex = rhs->thunk.vtableIndex.value_or(0);
            if (lhsIndex != rhsIndex) {
                return lhsIndex < rhsIndex;
            }
            return lhs->function.name < rhs->function.name;
        });
        segments.push_back(LocalGuidSegment{guidSymbol, items});
    }
    std::sort(segments.begin(), segments.end(), [](const LocalGuidSegment& lhs, const LocalGuidSegment& rhs) {
        const int lhsIndex = lhs.items.empty() ? 0 : lhs.items.front()->thunk.vtableIndex.value_or(0);
        const int rhsIndex = rhs.items.empty() ? 0 : rhs.items.front()->thunk.vtableIndex.value_or(0);
        if (lhsIndex != rhsIndex) {
            return lhsIndex < rhsIndex;
        }
        return lhs.guidSymbol < rhs.guidSymbol;
    });
    return segments;
}

bool canCascadeSegments(const std::vector<LocalGuidSegment>& segments) {
    if (segments.size() < 2) {
        return false;
    }
    int previousMaxSlot = 2;
    for (const LocalGuidSegment& segment : segments) {
        if (segment.items.empty()) {
            return false;
        }
        const int minSlot = segment.items.front()->thunk.vtableIndex.value_or(3);
        if (minSlot <= previousMaxSlot) {
            return false;
        }
        previousMaxSlot = std::max(previousMaxSlot, segment.items.back()->thunk.vtableIndex.value_or(minSlot));
    }
    return true;
}

std::string cascadingInterfaceName(const InterfaceGroup& group, size_t segmentIndex, size_t segmentCount) {
    if (segmentIndex + 1 == segmentCount) {
        return group.interfaceName;
    }
    return group.interfaceName + "_Cascade_" + std::to_string(segmentIndex);
}

std::string normalizeIdlSourceType(const ParameterInfo& parameter) {
    std::string rawType = parameter.rawType;
    rawType = std::regex_replace(rawType, std::regex(R"(\bconst\b)"), "");
    rawType = std::regex_replace(rawType, std::regex(R"(\bvolatile\b)"), "");
    rawType = stripStandaloneSalTokens(rawType);
    rawType = std::regex_replace(rawType, std::regex(R"(\([^)]*\))"), " ");
    rawType = std::regex_replace(rawType, std::regex(R"(\[[^\]]*\])"), " ");
    rawType = trim(rawType);
    rawType.erase(std::remove(rawType.begin(), rawType.end(), '*'), rawType.end());
    return cleanupWhitespace(rawType);
}

std::string makePointerAliasName(const std::string& rawType, int pointerDepth) {
    std::string base;
    if (rawType == "void") {
        base = "Void";
    } else if (rawType == "char") {
        base = "Char";
    } else if (rawType == "wchar_t") {
        base = "WChar";
    } else {
        base = sanitizeIdentifier(rawType);
    }
    for (int i = 0; i < pointerDepth; ++i) {
        base += "Ptr";
    }
    return base;
}

std::string mapIdlType(const ParameterInfo& parameter, std::map<std::string, std::string>& customTypeDecls) {
    std::string rawType = normalizeIdlSourceType(parameter);
    if (parameter.pointerDepth == 0 && rawType == "void") {
        return "void";
    }
    static const std::unordered_map<std::string, std::string> builtins = {
        {"bool", "boolean"},
        {"char", "char"},
        {"wchar_t", "wchar_t"},
        {"int8_t", "small"},
        {"uint8_t", "byte"},
        {"int16_t", "short"},
        {"uint16_t", "unsigned short"},
        {"int32_t", "long"},
        {"uint32_t", "unsigned long"},
        {"int64_t", "hyper"},
        {"uint64_t", "unsigned hyper"},
        {"size_t", "unsigned hyper"},
        {"time_t", "hyper"},
        {"float", "float"},
        {"double", "double"},
        {"HRESULT", "long"}
    };

    if (parameter.pointerDepth > 0) {
        std::string aliasName = makePointerAliasName(rawType, parameter.pointerDepth);
        if (customTypeDecls.find(aliasName) == customTypeDecls.end()) {
            if (rawType == "char" && parameter.pointerDepth == 1) {
                customTypeDecls.emplace(aliasName, "typedef [string] char* " + aliasName + ";");
            } else if (rawType == "wchar_t" && parameter.pointerDepth == 1) {
                customTypeDecls.emplace(aliasName, "typedef [string] wchar_t* " + aliasName + ";");
            } else if (parameter.pointerDepth > 1) {
                const std::string pointeeAlias = makePointerAliasName(rawType, parameter.pointerDepth - 1);
                ParameterInfo pointeeParameter = parameter;
                pointeeParameter.pointerDepth -= 1;
                mapIdlType(pointeeParameter, customTypeDecls);
                customTypeDecls.emplace(aliasName, "typedef [ptr] " + pointeeAlias + "* " + aliasName + ";");
            } else if (rawType == "void") {
                customTypeDecls.emplace(aliasName, "typedef [ptr] byte* " + aliasName + ";");
            } else {
                std::string baseName;
                auto builtin = builtins.find(rawType);
                if (builtin != builtins.end()) {
                    baseName = builtin->second;
                } else if (std::regex_match(rawType, std::regex(R"([A-Za-z_][A-Za-z0-9_]*)"))) {
                    baseName = rawType;
                    if (customTypeDecls.find(baseName) == customTypeDecls.end()) {
                        customTypeDecls.emplace(baseName, "typedef hyper " + baseName + ";");
                    }
                } else {
                    baseName = "hyper";
                }
                customTypeDecls.emplace(aliasName, "typedef [ptr] " + baseName + "* " + aliasName + ";");
            }
        }
        return aliasName;
    }

    auto it = builtins.find(rawType);
    if (it != builtins.end()) {
        return it->second;
    }
    if (std::regex_match(rawType, std::regex(R"([A-Za-z_][A-Za-z0-9_]*)"))) {
        if (customTypeDecls.find(rawType) == customTypeDecls.end()) {
            customTypeDecls.emplace(rawType, "typedef hyper " + rawType + ";");
        }
        return rawType;
    }
    return "hyper";
}

std::string mapIdlReturnType(const ApiFunction& fn, std::map<std::string, std::string>& customTypeDecls) {
    ParameterInfo parameter;
    parameter.rawType = functionReturnType(fn);
    parameter.pointerDepth = static_cast<int>(std::count(parameter.rawType.begin(), parameter.rawType.end(), '*'));
    return mapIdlType(parameter, customTypeDecls);
}

std::string idlDirectionAttribute(const ParameterInfo& parameter) {
    if (parameter.direction == "inout") {
        return "in, out";
    }
    return parameter.direction;
}

std::string idlIdentifier(std::string name) {
    static const std::set<std::string> reserved = {
        "async", "attribute", "boolean", "byte", "case", "char", "const", "context_handle",
        "cpp_quote", "default", "dispinterface", "double", "enum", "error_status_t", "float",
        "handle_t", "helpcontext", "helpfile", "helpstring", "hyper", "import", "in", "interface",
        "library", "local", "long", "module", "object", "out", "pointer_default", "properties",
        "readonly", "short", "signed", "string", "struct", "switch", "typedef", "union",
        "unsigned", "uuid", "version", "void", "wchar_t"
    };
    if (reserved.find(name) != reserved.end()) {
        name += "_";
    }
    return name;
}

std::string buildIdl(const std::vector<MappingEntry>& mappings) {
    std::vector<InterfaceGroup> groups = buildInterfaceGroups(mappings);
    std::vector<ClassGroup> classes = buildClassGroups(groups);
    const auto idlGuidSymbols = computeIdlGuidSymbols(groups);
    const auto inheritance = buildInterfaceInheritanceMap(classes);

    std::map<std::string, std::string> customTypeDecls;
    std::ostringstream out;
    out << "import \"unknwn.idl\";\n\n";
    out << "[\n";
    out << "    uuid(00000000-0000-0000-0000-000000000000),\n";
    out << "    version(1.0)\n";
    out << "]\n";
    out << "library GdkGenerated\n";
    out << "{\n";

    for (const InterfaceGroup& group : groups) {
        for (const MappingEntry* item : group.items) {
            mapIdlReturnType(item->function, customTypeDecls);
            for (const ParameterInfo& parameter : item->function.parameters) {
                mapIdlType(parameter, customTypeDecls);
            }
        }
    }

    for (const auto& [_, decl] : customTypeDecls) {
        out << "    " << decl << "\n";
    }
    if (!customTypeDecls.empty()) {
        out << "\n";
    }

    for (const InterfaceGroup& group : groups) {
        auto guidIt = idlGuidSymbols.find(&group);
        const InterfaceGroup* parent = nullptr;
        auto parentIt = inheritance.find(&group);
        if (parentIt != inheritance.end()) {
            parent = parentIt->second;
        }
        const std::vector<LocalGuidSegment> segments = buildLocalGuidSegments(group);
        if (canCascadeSegments(segments)) {
            std::string previousInterfaceName = parent != nullptr ? parent->interfaceName : "IUnknown";
            int previousMaxSlot = parent != nullptr ? groupMaxSlot(*parent) : 2;
            for (size_t segmentIndex = 0; segmentIndex < segments.size(); ++segmentIndex) {
                const LocalGuidSegment& segment = segments[segmentIndex];
                const std::string interfaceName = cascadingInterfaceName(group, segmentIndex, segments.size());
                out << "    [uuid(" << guidTextFromSymbol(segment.guidSymbol) << ")]\n";
                out << "    interface " << interfaceName << " : " << previousInterfaceName << "\n";
                out << "    {\n";
                int nextSlot = previousMaxSlot + 1;
                for (const MappingEntry* item : segment.items) {
                    const int slot = item->thunk.vtableIndex.value_or(nextSlot);
                    while (nextSlot < slot) {
                        out << "        [local] HRESULT __ReservedSlot" << nextSlot << "();\n";
                        ++nextSlot;
                    }
                    out << "        [helpstring(\"" << item->function.name << "\")] "
                        << mapIdlReturnType(item->function, customTypeDecls) << " " << item->function.name << "(";
                    for (size_t i = 0; i < item->function.parameters.size(); ++i) {
                        if (i != 0) {
                            out << ", ";
                        }
                        const ParameterInfo& parameter = item->function.parameters[i];
                        out << "[" << idlDirectionAttribute(parameter) << "] "
                            << mapIdlType(parameter, customTypeDecls)
                            << " "
                            << idlIdentifier(parameter.name);
                    }
                    out << ");\n";
                    nextSlot = slot + 1;
                }
                out << "    };\n\n";
                previousInterfaceName = interfaceName;
                previousMaxSlot = std::max(previousMaxSlot, segment.items.back()->thunk.vtableIndex.value_or(previousMaxSlot));
            }
            continue;
        }

        const std::string iidSymbol =
            (guidIt != idlGuidSymbols.end() && !guidIt->second.empty()) ? guidIt->second.front() : "";
        out << "    [uuid(" << guidTextFromSymbol(iidSymbol) << ")]\n";
        out << "    interface " << group.interfaceName << " : "
            << (parent != nullptr ? parent->interfaceName : "IUnknown") << "\n";
        out << "    {\n";
        int nextSlot = parent != nullptr ? groupMaxSlot(*parent) + 1 : 3;
        for (const MappingEntry* item : group.items) {
            const int slot = item->thunk.vtableIndex.value_or(nextSlot);
            while (nextSlot < slot) {
                out << "        [local] HRESULT __ReservedSlot" << nextSlot << "();\n";
                ++nextSlot;
            }
            out << "        [helpstring(\"" << item->function.name << "\")] "
                << mapIdlReturnType(item->function, customTypeDecls) << " " << item->function.name << "(";
            for (size_t i = 0; i < item->function.parameters.size(); ++i) {
                if (i != 0) {
                    out << ", ";
                }
                const ParameterInfo& parameter = item->function.parameters[i];
                out << "[" << idlDirectionAttribute(parameter) << "] "
                    << mapIdlType(parameter, customTypeDecls)
                    << " "
                    << idlIdentifier(parameter.name);
            }
            out << ");\n";
            nextSlot = slot + 1;
        }
        out << "    };\n\n";

        if (guidIt != idlGuidSymbols.end()) {
            for (size_t aliasIndex = 1; aliasIndex < guidIt->second.size(); ++aliasIndex) {
                const std::string& aliasGuidSymbol = guidIt->second[aliasIndex];
                out << "    [uuid(" << guidTextFromSymbol(aliasGuidSymbol) << ")]\n";
                out << "    interface " << interfaceGuidAliasName(group, aliasIndex) << " : " << group.interfaceName << "\n";
                out << "    {\n";
                out << "    };\n\n";
            }
        }
    }

    for (const ClassGroup& cls : classes) {
        const std::string clsidSymbol = effectiveClassGuidSymbol(cls);
        if (!guidInitializerFromSymbol(clsidSymbol).has_value()) {
            continue;
        }
        out << "    [uuid(" << guidTextFromSymbol(clsidSymbol) << ")]\n";
        out << "    coclass " << cls.className << "\n";
        out << "    {\n";
        for (size_t i = 0; i < cls.interfaces.size(); ++i) {
            out << "        ";
            if (i == 0) {
                out << "[default] ";
            }
            out << "interface " << cls.interfaces[i]->interfaceName << ";\n";
        }
        out << "    };\n\n";
    }
    out << "};\n";
    return out.str();
}

std::string buildAdapterHeader(const std::vector<MappingEntry>& mappings) {
    std::vector<InterfaceGroup> groups = buildInterfaceGroups(mappings);
    std::vector<ClassGroup> classes = buildClassGroups(groups);
    const auto inheritance = buildInterfaceInheritanceMap(classes);
    std::map<const InterfaceGroup*, std::vector<const MappingEntry*>> expandedItemCache;

    std::ostringstream out;
    out << "#pragma once\n\n";
    out << "#include <stdint.h>\n";
    out << "#include <windows.h>\n";
    out << "#include <unknwn.h>\n\n";
    out << "extern \"C\" {\n";
    std::set<std::string> includedHeaders;
    for (const MappingEntry& entry : mappings) {
        if (includedHeaders.insert(entry.function.headerName).second) {
            out << "#include <" << entry.function.headerName << ">\n";
        }
    }
    out << "}\n\n";

    for (const InterfaceGroup& group : groups) {
        out << "struct " << group.interfaceName << ";\n";
        out << "struct " << group.interfaceName << "Vtbl {\n";
        out << "    HRESULT (STDMETHODCALLTYPE* QueryInterface)(" << group.interfaceName << "* self, REFIID iid, void** object);\n";
        out << "    ULONG (STDMETHODCALLTYPE* AddRef)(" << group.interfaceName << "* self);\n";
        out << "    ULONG (STDMETHODCALLTYPE* Release)(" << group.interfaceName << "* self);\n";
        const std::vector<const MappingEntry*> expandedItems =
            buildExpandedInterfaceItems(group, inheritance, expandedItemCache);
        int nextSlot = 3;
        for (const MappingEntry* item : expandedItems) {
            const int slot = item->thunk.vtableIndex.value_or(nextSlot);
            while (nextSlot < slot) {
                out << "    void* __ReservedSlot" << nextSlot << ";\n";
                ++nextSlot;
            }
            out << "    " << functionReturnType(item->function) << " (STDMETHODCALLTYPE* " << item->function.name
                << ")(" << group.interfaceName << "* self";
            if (!item->function.parameters.empty()) {
                out << ", " << parameterDeclarations(item->function);
            }
            out << ");\n";
            nextSlot = slot + 1;
        }
        out << "};\n";
        out << "struct " << group.interfaceName << " { const " << group.interfaceName << "Vtbl* lpVtbl; };\n";
        out << "\n";
    }

    for (const ClassGroup& cls : classes) {
        out << "struct " << cls.className << " {\n";
        for (const InterfaceGroup* group : cls.interfaces) {
            out << "    " << group->interfaceName << " " << interfaceFieldName(*group) << ";\n";
        }
        out << "    volatile LONG refCount;\n";
        out << "};\n\n";
    }

    out << "extern \"C\" HRESULT QueryGeneratedInterface(REFCLSID clsid, REFIID iid, void** object);\n";

    return out.str();
}

std::string buildAdapterCpp(const std::vector<MappingEntry>& mappings) {
    std::vector<InterfaceGroup> groups = buildInterfaceGroups(mappings);
    std::vector<ClassGroup> classes = buildClassGroups(groups);
    const auto assignedGuidSymbols = computeAssignedGuidSymbols(groups);
    const auto inheritance = buildInterfaceInheritanceMap(classes);
    std::map<const InterfaceGroup*, std::vector<const MappingEntry*>> expandedItemCache;

    std::ostringstream out;
    out << "#include \"generated_adapter.h\"\n\n";
    out << "#include <stdlib.h>\n";
    out << "#include <stddef.h>\n\n";
    out << "namespace {\n";

    for (const ClassGroup& cls : classes) {
        if (auto guid = guidInitializerFromSymbol(effectiveClassGuidSymbol(cls)); guid.has_value()) {
            out << "const GUID " << classGuidConstantName(cls) << " = " << *guid << ";\n";
        }
    }
    if (!classes.empty()) {
        out << "\n";
    }

    for (const InterfaceGroup& group : groups) {
        const ClassGroup* cls = nullptr;
        for (const ClassGroup& candidate : classes) {
            for (const InterfaceGroup* iface : candidate.interfaces) {
                if (iface == &group) {
                    cls = &candidate;
                    break;
                }
            }
            if (cls) {
                break;
            }
        }
        if (!cls) {
            throw std::runtime_error("missing class group for interface " + group.interfaceName);
        }

        auto guidIt = assignedGuidSymbols.find(&group);
        if (guidIt == assignedGuidSymbols.end()) {
            continue;
        }
        for (size_t aliasIndex = 0; aliasIndex < guidIt->second.size(); ++aliasIndex) {
            if (auto guid = guidInitializerFromSymbol(guidIt->second[aliasIndex]); guid.has_value()) {
                out << "const GUID " << interfaceGuidConstantName(group, aliasIndex) << " = " << *guid << ";\n";
            }
        }
    }
    if (!groups.empty()) {
        out << "\n";
    }

    for (const InterfaceGroup& group : groups) {
        const ClassGroup* cls = nullptr;
        for (const ClassGroup& candidate : classes) {
            for (const InterfaceGroup* iface : candidate.interfaces) {
                if (iface == &group) {
                    cls = &candidate;
                    break;
                }
            }
            if (cls) {
                break;
            }
        }
        if (!cls) {
            throw std::runtime_error("missing class group for interface " + group.interfaceName);
        }

        const std::string& className = cls->className;
        const std::string fieldName = interfaceFieldName(group);
        const std::string cName = sanitizeIdentifier(group.interfaceName);
        out << className << "* ToImpl(" << group.interfaceName << "* self) {\n";
        out << "    return reinterpret_cast<" << className << "*>(reinterpret_cast<char*>(self) - offsetof(" << className
            << ", " << fieldName << "));\n";
        out << "}\n\n";
        out << "HRESULT STDMETHODCALLTYPE " << cName << "_QueryInterface(" << group.interfaceName << "* self, REFIID iid, void** object) {\n";
        out << "    if (!object) {\n";
        out << "        return E_POINTER;\n";
        out << "    }\n";
        out << "    *object = nullptr;\n";
        out << "    " << className << "* impl = ToImpl(self);\n";
        out << "    if (InlineIsEqualGUID(iid, IID_IUnknown)) {\n";
        out << "        *object = &impl->" << interfaceFieldName(*cls->interfaces.front()) << ";\n";
        out << "    }\n";
        std::set<std::string> emittedIids;
        for (const InterfaceGroup* candidate : cls->interfaces) {
            auto guidIt = assignedGuidSymbols.find(candidate);
            if (guidIt == assignedGuidSymbols.end()) {
                continue;
            }
            for (size_t aliasIndex = 0; aliasIndex < guidIt->second.size(); ++aliasIndex) {
                const std::string& guidSymbol = guidIt->second[aliasIndex];
                if (!emittedIids.insert(guidSymbol).second) {
                    continue;
                }
                if (guidInitializerFromSymbol(guidSymbol).has_value()) {
                    out << "    else if (InlineIsEqualGUID(iid, " << interfaceGuidConstantName(*candidate, aliasIndex) << ")) {\n";
                    out << "        *object = &impl->" << interfaceFieldName(*candidate) << ";\n";
                    out << "    }\n";
                }
            }
        }
        out << "    if (!*object) {\n";
        out << "        return E_NOINTERFACE;\n";
        out << "    }\n";
        out << "    InterlockedIncrement(&impl->refCount);\n";
        out << "    return S_OK;\n";
        out << "}\n\n";
        out << "ULONG STDMETHODCALLTYPE " << cName << "_AddRef(" << group.interfaceName << "* self) {\n";
        out << "    return static_cast<ULONG>(InterlockedIncrement(&ToImpl(self)->refCount));\n";
        out << "}\n\n";
        out << "ULONG STDMETHODCALLTYPE " << cName << "_Release(" << group.interfaceName << "* self) {\n";
        out << "    " << className << "* impl = ToImpl(self);\n";
        out << "    ULONG refCount = static_cast<ULONG>(InterlockedDecrement(&impl->refCount));\n";
        out << "    if (refCount == 0) {\n";
        out << "        free(impl);\n";
        out << "    }\n";
        out << "    return refCount;\n";
        out << "}\n\n";

        const std::vector<const MappingEntry*> expandedItems =
            buildExpandedInterfaceItems(group, inheritance, expandedItemCache);
        for (const MappingEntry* item : expandedItems) {
            out << functionReturnType(item->function) << " STDMETHODCALLTYPE " << cName << "_" << item->function.name << "("
                << group.interfaceName << "* self";
            if (!item->function.parameters.empty()) {
                out << ", " << parameterDeclarations(item->function);
            }
            out << ") {\n";
            out << "    (void)self;\n";
            if (functionReturnsVoid(item->function)) {
                out << "    " << item->function.name << "(" << parameterNamesForCall(item->function) << ");\n";
            } else {
                out << "    return " << item->function.name << "(" << parameterNamesForCall(item->function) << ");\n";
            }
            out << "}\n\n";
        }

        out << "const " << group.interfaceName << "Vtbl k" << cName << "Vtbl = {\n";
        out << "    &" << cName << "_QueryInterface,\n";
        out << "    &" << cName << "_AddRef,\n";
        out << "    &" << cName << "_Release";
        int nextSlot = 3;
        for (const MappingEntry* item : expandedItems) {
            const int slot = item->thunk.vtableIndex.value_or(nextSlot);
            while (nextSlot < slot) {
                out << ",\n    nullptr";
                ++nextSlot;
            }
            out << ",\n    &" << cName << "_" << item->function.name;
            nextSlot = slot + 1;
        }
        out << "\n};\n\n";
    }

    for (const ClassGroup& cls : classes) {
        if (cls.interfaces.empty()) {
            continue;
        }
        const std::string createName = "Create" + sanitizeIdentifier(cls.className);
        const InterfaceGroup& firstInterface = *cls.interfaces.front();
        out << "HRESULT " << createName << "(REFIID iid, void** object) {\n";
        out << "    if (!object) {\n";
        out << "        return E_POINTER;\n";
        out << "    }\n";
        out << "    *object = nullptr;\n";
        out << "    " << cls.className << "* impl = static_cast<" << cls.className << "*>(calloc(1, sizeof(" << cls.className << ")));\n";
        out << "    if (!impl) {\n";
        out << "        return E_OUTOFMEMORY;\n";
        out << "    }\n";
        for (const InterfaceGroup* group : cls.interfaces) {
            out << "    impl->" << interfaceFieldName(*group) << ".lpVtbl = &k" << sanitizeIdentifier(group->interfaceName) << "Vtbl;\n";
        }
        out << "    impl->refCount = 0;\n";
        out << "    HRESULT hr = " << sanitizeIdentifier(firstInterface.interfaceName) << "_QueryInterface(&impl->"
            << interfaceFieldName(firstInterface) << ", iid, object);\n";
        out << "    if (FAILED(hr)) {\n";
        out << "        free(impl);\n";
        out << "    }\n";
        out << "    return hr;\n";
        out << "}\n\n";
    }
    out << "} // namespace\n\n";
    out << "extern \"C\" HRESULT QueryGeneratedInterface(REFCLSID clsid, REFIID iid, void** object) {\n";
    out << "    if (!object) {\n";
    out << "        return E_POINTER;\n";
    out << "    }\n";
    out << "    *object = nullptr;\n";
    bool emittedClassBranch = false;
    for (const ClassGroup& cls : classes) {
        if (!guidInitializerFromSymbol(effectiveClassGuidSymbol(cls)).has_value()) {
            continue;
        }
        out << "    " << (emittedClassBranch ? "else if" : "if") << " (InlineIsEqualGUID(clsid, " << classGuidConstantName(cls) << ")) {\n";
        out << "        return Create" << sanitizeIdentifier(cls.className) << "(iid, object);\n";
        out << "    }\n";
        emittedClassBranch = true;
    }
    out << "    return CLASS_E_CLASSNOTAVAILABLE;\n";
    out << "}\n";
    return out.str();
}

bool isCoreXAsyncFunction(const std::string& functionName) {
    static const std::set<std::string> coreNames = {
        "XAsyncGetStatus",
        "XAsyncGetResultSize",
        "XAsyncCancel",
        "XAsyncRun",
        "XAsyncBegin",
        "XAsyncSchedule",
        "XAsyncComplete",
        "XAsyncGetResult"
    };
    return coreNames.find(functionName) != coreNames.end();
}

std::optional<std::string> asyncFunctionNameForResultLike(const std::string& functionName) {
    if (endsWith(functionName, "ResultSize")) {
        std::string base = functionName.substr(0, functionName.size() - std::string("ResultSize").size());
        return endsWith(base, "Async") ? base : base + "Async";
    }
    if (endsWith(functionName, "Result")) {
        std::string base = functionName.substr(0, functionName.size() - std::string("Result").size());
        return endsWith(base, "Async") ? base : base + "Async";
    }
    return std::nullopt;
}

std::string stripSalAnnotations(std::string value) {
    value = stripStandaloneSalTokens(value);
    value = cleanupWhitespace(value);
    return value;
}

std::string stripConstQualifiers(std::string value) {
    value = std::regex_replace(value, std::regex(R"(\bconst\s+)"), "");
    return cleanupWhitespace(value);
}

std::string normalizePointerSpacing(std::string value) {
    value = std::regex_replace(value, std::regex(R"(\s*\*\s*)"), "*");
    return cleanupWhitespace(value);
}

std::string normalizedTypeForParameter(const ParameterInfo& parameter) {
    return normalizePointerSpacing(stripSalAnnotations(parameter.rawType));
}

std::string normalizedDeclarationForParameter(const ParameterInfo& parameter) {
    return normalizePointerSpacing(stripSalAnnotations(parameter.rawDeclaration));
}

std::string normalizedPointeeBaseType(const ParameterInfo& parameter) {
    std::string type = normalizedTypeForParameter(parameter);
    type = std::regex_replace(type, std::regex(R"(\*)"), "");
    type = stripConstQualifiers(type);
    return cleanupWhitespace(type);
}

bool isOwnedCStringParameter(const ParameterInfo& parameter) {
    return normalizedPointeeBaseType(parameter) == "char" &&
           normalizedTypeForParameter(parameter).find("**") == std::string::npos &&
           normalizedTypeForParameter(parameter).find('*') != std::string::npos;
}

bool isOwnedWideCStringParameter(const ParameterInfo& parameter) {
    return normalizedPointeeBaseType(parameter) == "wchar_t" &&
           normalizedTypeForParameter(parameter).find("**") == std::string::npos &&
           normalizedTypeForParameter(parameter).find('*') != std::string::npos;
}

bool isOwnedCStringArrayParameter(const ParameterInfo& parameter) {
    const std::string normalizedDeclaration = normalizedDeclarationForParameter(parameter);
    return normalizedDeclaration.find("char**") != std::string::npos;
}

std::optional<std::string> extractCountExpressionFromAnnotation(const ParameterInfo& parameter) {
    static const std::regex countRegex(
        R"(_In(?:_opt)?(?:_z)?_count_\(([^)]*)\)|_In_reads(?:_opt)?_\(([^)]*)\)|_In_reads_bytes(?:_opt)?_\(([^)]*)\))");
    std::smatch match;
    if (!std::regex_search(parameter.rawDeclaration, match, countRegex)) {
        return std::nullopt;
    }
    for (size_t i = 1; i < match.size(); ++i) {
        if (match[i].matched) {
            return cleanupWhitespace(match[i].str());
        }
    }
    return std::nullopt;
}

std::optional<std::string> guessCountParameterName(const ApiFunction& fn, const ParameterInfo& parameter) {
    const std::string name = effectiveParameterName(parameter);
    std::vector<std::string> candidates = {
        name + "Count",
        name + "Size",
        name + "Length",
        name + "Bytes",
    };
    if (!name.empty() && name.back() == 's') {
        candidates.push_back(name.substr(0, name.size() - 1) + "Count");
    }
    for (const ParameterInfo& candidate : fn.parameters) {
        const std::string candidateName = effectiveParameterName(candidate);
        for (const std::string& wanted : candidates) {
            if (candidateName == wanted) {
                return candidateName;
            }
        }
    }
    return std::nullopt;
}

std::optional<std::string> countExpressionForCapturedParameter(const ApiFunction& fn, const ParameterInfo& parameter) {
    if (auto fromAnnotation = extractCountExpressionFromAnnotation(parameter); fromAnnotation.has_value()) {
        return fromAnnotation;
    }
    return guessCountParameterName(fn, parameter);
}

std::string rewriteExpressionForPrefix(std::string expression, const ApiFunction& fn, const std::string& prefix) {
    expression = cleanupWhitespace(expression);
    for (const ParameterInfo& parameter : fn.parameters) {
        const std::string name = effectiveParameterName(parameter);
        if (name.empty()) {
            continue;
        }
        expression = std::regex_replace(expression,
                                        std::regex("\\b" + name + "\\b"),
                                        prefix + name);
    }
    expression = std::regex_replace(expression, std::regex(R"(\*\s*([A-Za-z_][A-Za-z0-9_:>\-]*))"), "(*$1)");
    return expression;
}

std::string rewriteExpressionForContext(std::string expression, const ApiFunction& fn) {
    return rewriteExpressionForPrefix(std::move(expression), fn, "context->");
}

std::string rewriteExpressionForLocal(std::string expression, const ApiFunction& fn) {
    return rewriteExpressionForPrefix(std::move(expression), fn, "");
}

bool isOwnedCountedBufferParameter(const ApiFunction& fn, const ParameterInfo& parameter) {
    if (parameter.direction != "in") {
        return false;
    }
    if (isOwnedCStringParameter(parameter) || isOwnedWideCStringParameter(parameter) || isOwnedCStringArrayParameter(parameter)) {
        return false;
    }
    if (parameter.pointerDepth < 1) {
        return false;
    }
    return countExpressionForCapturedParameter(fn, parameter).has_value();
}

std::string pointeeTypeForOutputParameter(const ParameterInfo& parameter) {
    std::string value = stripSalAnnotations(parameter.rawType);
    size_t star = value.rfind('*');
    if (star != std::string::npos) {
        value = trim(value.substr(0, star));
    }
    return cleanupWhitespace(value);
}

bool isSimpleSupportedAsyncWrapper(const std::string& asyncName) {
    static const std::set<std::string> supported = {
        "XNetworkingQueryPreferredLocalUdpMultiplayerPortAsync",
        "XGameSaveGetRemainingQuotaAsync",
        "XGameSaveInitializeProviderAsync",
        "XGameSaveDeleteContainerAsync",
        "XGameSaveSubmitUpdateAsync",
        "XPackageInstallChunksAsync"
    };
    return supported.find(asyncName) != supported.end();
}

bool isSimpleStoredResultParameter(const ParameterInfo& parameter) {
    const std::string declaration = parameter.rawDeclaration;
    if (declaration.find("_Out") == std::string::npos) {
        return false;
    }
    if (declaration.find('[') != std::string::npos || declaration.find(']') != std::string::npos) {
        return false;
    }
    return stripSalAnnotations(parameter.rawType).find('*') != std::string::npos;
}

bool resultLikeFunctionHasPayload(const ApiFunction& fn) {
    bool hasPayload = false;
    for (const ParameterInfo& parameter : fn.parameters) {
        if (normalizedTypeForParameter(parameter).find("XAsyncBlock*") != std::string::npos) {
            continue;
        }
        if (!isSimpleStoredResultParameter(parameter)) {
            return false;
        }
        hasPayload = true;
    }
    return hasPayload;
}

bool isXAsyncBlockParameter(const ParameterInfo& parameter) {
    return normalizedTypeForParameter(parameter).find("XAsyncBlock*") != std::string::npos;
}

size_t findAsyncBlockParameterIndex(const ApiFunction& fn) {
    for (size_t i = 0; i < fn.parameters.size(); ++i) {
        if (isXAsyncBlockParameter(fn.parameters[i])) {
            return i;
        }
    }
    return fn.parameters.size();
}

void emitStubTodoComment(std::ostringstream& out,
                         const MappingEntry& entry,
                         const std::unordered_map<std::string, std::string>& stubInterfaceNames) {
    const auto interfaceIt = stubInterfaceNames.find(entry.function.name);
    const std::string& interfaceName = interfaceIt == stubInterfaceNames.end() ? entry.thunk.interfaceName : interfaceIt->second;
    out << "    // TODO: bind to " << (interfaceName.empty() ? "non-COM thunk" : interfaceName)
        << " slot ";
    if (entry.thunk.vtableIndex.has_value()) {
        out << *entry.thunk.vtableIndex;
    } else {
        out << "n/a";
    }
    out << ".\n";
}

void emitVoidCasts(std::ostringstream& out, const ApiFunction& fn) {
    for (const ParameterInfo& parameter : fn.parameters) {
        out << "    (void)" << effectiveParameterName(parameter) << ";\n";
    }
}

void emitDefaultStubBody(std::ostringstream& out, const ApiFunction& fn) {
    emitVoidCasts(out, fn);
    if (functionReturnsHresult(fn)) {
        out << "    return E_NOTIMPL;\n";
    } else if (!functionReturnsVoid(fn)) {
        out << "    return {};\n";
    }
}

std::string buildStubCpp(const std::vector<MappingEntry>& mappings) {
    std::vector<InterfaceGroup> groups = buildInterfaceGroups(mappings);
    std::unordered_map<std::string, std::string> stubInterfaceNames;
    for (const InterfaceGroup& group : groups) {
        for (const MappingEntry* item : group.items) {
            stubInterfaceNames[item->function.name] = group.interfaceName;
        }
    }
    std::unordered_map<std::string, const MappingEntry*> mappingByName;
    for (const MappingEntry& entry : mappings) {
        mappingByName[entry.function.name] = &entry;
    }

    std::ostringstream out;
    out << "#include <stdlib.h>\n";
    out << "#include <stdint.h>\n";
    out << "#include <stddef.h>\n";
    out << "#include <string.h>\n";
    out << "#include <windows.h>\n";
    out << "#include <unknwn.h>\n\n";
    out << "extern \"C\" {\n";
    std::set<std::string> includedHeaders;
    for (const MappingEntry& entry : mappings) {
        if (includedHeaders.insert(entry.function.headerName).second) {
            out << "#include <" << entry.function.headerName << ">\n";
        }
    }
    out << "}\n\n";
    out << "namespace {\n";
    out << "template <typename T>\n";
    out << "HRESULT GeneratedAsyncReadResult(XAsyncBlock* asyncBlock, const void* identity, T* payload) {\n";
    out << "    return XAsyncGetResult(asyncBlock, identity, sizeof(T), payload, nullptr);\n";
    out << "}\n\n";
    out << "HRESULT GeneratedAsyncReadNoPayloadResult(XAsyncBlock* asyncBlock, const void* identity) {\n";
    out << "    return XAsyncGetResult(asyncBlock, identity, 0, nullptr, nullptr);\n";
    out << "}\n";
    out << "\n";
    out << "char* GeneratedDuplicateString(const char* value) {\n";
    out << "    if (!value) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    const size_t length = strlen(value) + 1;\n";
    out << "    auto* copy = static_cast<char*>(malloc(length));\n";
    out << "    if (!copy) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    memcpy(copy, value, length);\n";
    out << "    return copy;\n";
    out << "}\n";
    out << "\n";
    out << "wchar_t* GeneratedDuplicateWideString(const wchar_t* value) {\n";
    out << "    if (!value) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    size_t length = 0;\n";
    out << "    while (value[length] != 0) {\n";
    out << "        ++length;\n";
    out << "    }\n";
    out << "    ++length;\n";
    out << "    auto* copy = static_cast<wchar_t*>(malloc(length * sizeof(wchar_t)));\n";
    out << "    if (!copy) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    memcpy(copy, value, length * sizeof(wchar_t));\n";
    out << "    return copy;\n";
    out << "}\n";
    out << "\n";
    out << "char** GeneratedDuplicateStringArray(const char* const* values, size_t count) {\n";
    out << "    if (!values || count == 0) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    auto* copy = static_cast<char**>(calloc(count, sizeof(char*)));\n";
    out << "    if (!copy) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    for (size_t i = 0; i < count; ++i) {\n";
    out << "        copy[i] = GeneratedDuplicateString(values[i]);\n";
    out << "        if (values[i] && !copy[i]) {\n";
    out << "            for (size_t j = 0; j < i; ++j) {\n";
    out << "                free(copy[j]);\n";
    out << "            }\n";
    out << "            free(copy);\n";
    out << "            return nullptr;\n";
    out << "        }\n";
    out << "    }\n";
    out << "    return copy;\n";
    out << "}\n";
    out << "\n";
    out << "void GeneratedFreeStringArray(char** values, size_t count) {\n";
    out << "    if (!values) {\n";
    out << "        return;\n";
    out << "    }\n";
    out << "    for (size_t i = 0; i < count; ++i) {\n";
    out << "        free(values[i]);\n";
    out << "    }\n";
    out << "    free(values);\n";
    out << "}\n";
    out << "\n";
    out << "template <typename T>\n";
    out << "T* GeneratedDuplicateArray(const T* values, size_t count) {\n";
    out << "    if (!values || count == 0) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    auto* copy = static_cast<T*>(malloc(sizeof(T) * count));\n";
    out << "    if (!copy) {\n";
    out << "        return nullptr;\n";
    out << "    }\n";
    out << "    memcpy(copy, values, sizeof(T) * count);\n";
    out << "    return copy;\n";
    out << "}\n";
    out << "} // namespace\n\n";

    for (const MappingEntry& entry : mappings) {
        // if (isCoreXAsyncFunction(entry.function.name)) {
        //     continue;
        // }

        out << "extern \"C\" " << functionReturnType(entry.function) << " " << entry.function.name << "("
            << parameterDeclarations(entry.function) << ") noexcept {\n";

        emitStubTodoComment(out, entry, stubInterfaceNames);

        if (entry.function.isAsync) {
            const bool simpleSupported = isSimpleSupportedAsyncWrapper(entry.function.name);
            const size_t asyncParameterIndex = findAsyncBlockParameterIndex(entry.function);
            const MappingEntry* resultEntry = nullptr;
            if (auto it = mappingByName.find(entry.function.name + "Result"); it != mappingByName.end()) {
                resultEntry = it->second;
            } else if (auto it = mappingByName.find(entry.function.name.substr(0, entry.function.name.size() - std::string("Async").size()) + "Result");
                       it != mappingByName.end()) {
                resultEntry = it->second;
            }
            const std::string syncName = entry.function.name.substr(0, entry.function.name.size() - std::string("Async").size());
            const MappingEntry* syncEntry = nullptr;
            if (auto it = mappingByName.find(syncName); it != mappingByName.end()) {
                syncEntry = it->second;
            }
            const bool hasResultPayload = resultEntry != nullptr && resultLikeFunctionHasPayload(resultEntry->function);

            out << "    struct AsyncContext {\n";
            out << "        HRESULT result = E_NOTIMPL;\n";
            out << "        bool canceled = false;\n";
            for (size_t i = 0; i < entry.function.parameters.size(); ++i) {
                if (i == asyncParameterIndex) {
                    continue;
                }
                out << "        " << stripConstQualifiers(entry.function.parameters[i].rawDeclaration) << ";\n";
            }
            if (hasResultPayload) {
                out << "        struct ResultPayload {\n";
                for (size_t i = 1; i < resultEntry->function.parameters.size(); ++i) {
                    const ParameterInfo& parameter = resultEntry->function.parameters[i];
                    out << "            " << pointeeTypeForOutputParameter(parameter) << " " << effectiveParameterName(parameter) << " {};\n";
                }
                out << "        } payload{};\n";
            }
            out << "        static void Destroy(AsyncContext* asyncContext) {\n";
            out << "            if (!asyncContext) {\n";
            out << "                return;\n";
            out << "            }\n";
            for (size_t i = 0; i < entry.function.parameters.size(); ++i) {
                if (i == asyncParameterIndex) {
                    continue;
                }
                const ParameterInfo& parameter = entry.function.parameters[i];
                const std::string parameterName = effectiveParameterName(parameter);
                if (isOwnedCStringParameter(parameter) || isOwnedWideCStringParameter(parameter)) {
                    out << "            free(asyncContext->" << parameterName << ");\n";
                } else if (isOwnedCStringArrayParameter(parameter)) {
                    const std::optional<std::string> countExpression = countExpressionForCapturedParameter(entry.function, parameter);
                    if (countExpression.has_value()) {
                        std::string destroyCountExpression = rewriteExpressionForContext(*countExpression, entry.function);
                        destroyCountExpression = std::regex_replace(destroyCountExpression, std::regex(R"(\bcontext->)"), "asyncContext->");
                        out << "            GeneratedFreeStringArray(asyncContext->" << parameterName << ", "
                            << destroyCountExpression << ");\n";
                    } else {
                        out << "            free(asyncContext->" << parameterName << ");\n";
                    }
                } else if (isOwnedCountedBufferParameter(entry.function, parameter)) {
                    out << "            free(asyncContext->" << effectiveParameterName(entry.function.parameters[i]) << ");\n";
                }
            }
            out << "            free(asyncContext);\n";
            out << "        }\n";
            out << "    };\n";
            out << "    auto* asyncContext = static_cast<AsyncContext*>(calloc(1, sizeof(AsyncContext)));\n";
            out << "    if (!asyncContext) {\n";
            out << "        return E_OUTOFMEMORY;\n";
            out << "    }\n";
            for (size_t i = 0; i < entry.function.parameters.size(); ++i) {
                if (i == asyncParameterIndex) {
                    continue;
                }
                const std::string parameterName = effectiveParameterName(entry.function.parameters[i]);
                const ParameterInfo& parameter = entry.function.parameters[i];
                if (isOwnedCStringParameter(parameter)) {
                    out << "    asyncContext->" << parameterName << " = GeneratedDuplicateString(" << parameterName << ");\n";
                    out << "    if (" << parameterName << " && !asyncContext->" << parameterName << ") {\n";
                    out << "        AsyncContext::Destroy(asyncContext);\n";
                    out << "        return E_OUTOFMEMORY;\n";
                    out << "    }\n";
                } else if (isOwnedWideCStringParameter(parameter)) {
                    out << "    asyncContext->" << parameterName << " = GeneratedDuplicateWideString(" << parameterName << ");\n";
                    out << "    if (" << parameterName << " && !asyncContext->" << parameterName << ") {\n";
                    out << "        AsyncContext::Destroy(asyncContext);\n";
                    out << "        return E_OUTOFMEMORY;\n";
                    out << "    }\n";
                } else if (isOwnedCStringArrayParameter(parameter)) {
                    const std::optional<std::string> countExpression = countExpressionForCapturedParameter(entry.function, parameter);
                    if (countExpression.has_value()) {
                        const std::string localCountExpression = rewriteExpressionForLocal(*countExpression, entry.function);
                        out << "    asyncContext->" << parameterName << " = GeneratedDuplicateStringArray(" << parameterName
                            << ", " << localCountExpression << ");\n";
                        out << "    if (" << parameterName << " && " << localCountExpression << " != 0 && !asyncContext->" << parameterName << ") {\n";
                        out << "        AsyncContext::Destroy(asyncContext);\n";
                        out << "        return E_OUTOFMEMORY;\n";
                        out << "    }\n";
                    } else {
                        out << "    asyncContext->" << parameterName << " = " << parameterName << ";\n";
                    }
                } else if (isOwnedCountedBufferParameter(entry.function, parameter)) {
                    const std::optional<std::string> countExpression = countExpressionForCapturedParameter(entry.function, parameter);
                    const std::string localCountExpression = rewriteExpressionForLocal(*countExpression, entry.function);
                    out << "    asyncContext->" << parameterName << " = GeneratedDuplicateArray(" << parameterName
                        << ", " << localCountExpression << ");\n";
                    out << "    if (" << parameterName << " && " << localCountExpression << " != 0 && !asyncContext->" << parameterName << ") {\n";
                    out << "        AsyncContext::Destroy(asyncContext);\n";
                        out << "        return E_OUTOFMEMORY;\n";
                    out << "    }\n";
                } else {
                    out << "    asyncContext->" << parameterName << " = " << parameterName << ";\n";
                }
            }
            out << "    HRESULT hr = XAsyncBegin(" << effectiveParameterName(entry.function.parameters[asyncParameterIndex])
                << ", asyncContext, XASYNC_IDENTITY(" << entry.function.name << "), __FUNCTION__,\n";
            out << "        [](XAsyncOp op, const XAsyncProviderData* data) -> HRESULT {\n";
            out << "            auto* asyncContext = static_cast<AsyncContext*>(data->context);\n";
            out << "            switch (op) {\n";
            out << "            case XAsyncOp::Begin:\n";
            out << "                return XAsyncSchedule(data->async, 0);\n";
            out << "            case XAsyncOp::DoWork:\n";
            out << "                if (asyncContext->canceled) {\n";
            out << "                    asyncContext->result = E_ABORT;\n";
            out << "                    XAsyncComplete(data->async, asyncContext->result, " << (hasResultPayload ? "sizeof(asyncContext->payload)" : "0") << ");\n";
            out << "                    return S_OK;\n";
            out << "                }\n";
            if (simpleSupported && syncEntry != nullptr) {
                out << "                asyncContext->result = " << syncName << "(";
                if (syncName == "XPackageInstallChunks") {
                    bool needsComma = false;
                    for (size_t i = 0; i < entry.function.parameters.size(); ++i) {
                        if (i == asyncParameterIndex) {
                            continue;
                        }
                        if (needsComma) {
                            out << ", ";
                        }
                        out << "asyncContext->" << effectiveParameterName(entry.function.parameters[i]);
                        needsComma = true;
                    }
                    out << ", nullptr";
                    if (resultEntry != nullptr) {
                        for (size_t i = 1; i < resultEntry->function.parameters.size(); ++i) {
                            out << ", &asyncContext->payload." << effectiveParameterName(resultEntry->function.parameters[i]);
                        }
                    }
                    out << ");\n";
                } else {
                    bool needsComma = false;
                    for (size_t i = 0; i < entry.function.parameters.size(); ++i) {
                        if (i == asyncParameterIndex) {
                            continue;
                        }
                        if (needsComma) {
                            out << ", ";
                        }
                        out << "asyncContext->" << effectiveParameterName(entry.function.parameters[i]);
                        needsComma = true;
                    }
                    if (syncEntry != nullptr && resultEntry != nullptr) {
                        size_t outputCount = resultEntry->function.parameters.size() - 1;
                        for (size_t i = syncEntry->function.parameters.size() - outputCount; i < syncEntry->function.parameters.size(); ++i) {
                            if (needsComma) {
                                out << ", ";
                            }
                            out << "&asyncContext->payload." << effectiveParameterName(resultEntry->function.parameters[1 + (i - (syncEntry->function.parameters.size() - outputCount))]);
                            needsComma = true;
                        }
                    }
                    out << ");\n";
                }
                if (hasResultPayload) {
                    out << "                XAsyncComplete(data->async, asyncContext->result, SUCCEEDED(asyncContext->result) ? sizeof(asyncContext->payload) : 0);\n";
                } else {
                    out << "                XAsyncComplete(data->async, asyncContext->result, 0);\n";
                }
            } else {
                out << "                asyncContext->result = E_NOTIMPL;\n";
                out << "                XAsyncComplete(data->async, asyncContext->result, " << (hasResultPayload ? "sizeof(asyncContext->payload)" : "0") << ");\n";
            }
            out << "                return S_OK;\n";
            out << "            case XAsyncOp::GetResult:\n";
            if (hasResultPayload) {
                out << "                if (SUCCEEDED(asyncContext->result)) {\n";
                out << "                    memcpy(data->buffer, &asyncContext->payload, sizeof(asyncContext->payload));\n";
                out << "                }\n";
            }
            out << "                return S_OK;\n";
            out << "            case XAsyncOp::Cancel:\n";
            out << "                asyncContext->canceled = true;\n";
            out << "                return S_OK;\n";
            out << "            case XAsyncOp::Cleanup:\n";
            out << "                AsyncContext::Destroy(asyncContext);\n";
            out << "                return S_OK;\n";
            out << "            }\n";
            out << "            return E_NOTIMPL;\n";
            out << "        });\n";
            out << "    if (FAILED(hr)) {\n";
            out << "        AsyncContext::Destroy(asyncContext);\n";
            out << "        return hr;\n";
            out << "    }\n";
            out << "    return hr;\n";
        } else if (auto asyncName = asyncFunctionNameForResultLike(entry.function.name); asyncName.has_value() &&
                   mappingByName.find(*asyncName) != mappingByName.end()) {
            const std::string asyncIdentity = "XASYNC_IDENTITY(" + *asyncName + ")";
            const size_t asyncParameterIndex = findAsyncBlockParameterIndex(entry.function);
            if (endsWith(entry.function.name, "ResultSize")) {
                size_t sizeParameterIndex = entry.function.parameters.size();
                for (size_t i = 0; i < entry.function.parameters.size(); ++i) {
                    if (i != asyncParameterIndex) {
                        sizeParameterIndex = i;
                        break;
                    }
                }
                const ParameterInfo& sizeParameter = entry.function.parameters[sizeParameterIndex];
                const std::string sizeParameterName = effectiveParameterName(sizeParameter);
                const std::string sizePointeeType = pointeeTypeForOutputParameter(sizeParameter);
                if (sizePointeeType == "size_t") {
                    out << "    return XAsyncGetResultSize(" << effectiveParameterName(entry.function.parameters[asyncParameterIndex]) << ", "
                        << sizeParameterName << ");\n";
                } else {
                    out << "    if (!" << sizeParameterName << ") {\n";
                    out << "        return E_POINTER;\n";
                    out << "    }\n";
                    out << "    size_t resultSize = 0;\n";
                    out << "    HRESULT hr = XAsyncGetResultSize(" << effectiveParameterName(entry.function.parameters[asyncParameterIndex]) << ", &resultSize);\n";
                    out << "    if (FAILED(hr)) {\n";
                    out << "        return hr;\n";
                    out << "    }\n";
                    if (sizePointeeType == "uint32_t") {
                        out << "    if (resultSize > UINT32_MAX) {\n";
                        out << "        return E_BOUNDS;\n";
                        out << "    }\n";
                    } else if (sizePointeeType == "int32_t") {
                        out << "    if (resultSize > INT32_MAX) {\n";
                        out << "        return E_BOUNDS;\n";
                        out << "    }\n";
                    }
                    out << "    *" << sizeParameterName << " = static_cast<" << sizePointeeType << ">(resultSize);\n";
                    out << "    return S_OK;\n";
                }
            } else if (resultLikeFunctionHasPayload(entry.function)) {
                    out << "    struct ResultPayload {\n";
                    for (size_t i = 1; i < entry.function.parameters.size(); ++i) {
                        const ParameterInfo& parameter = entry.function.parameters[i];
                        out << "        " << pointeeTypeForOutputParameter(parameter) << " " << effectiveParameterName(parameter) << " {};\n";
                    }
                    out << "    } payload{};\n";
                    out << "    HRESULT hr = GeneratedAsyncReadResult(" << effectiveParameterName(entry.function.parameters[asyncParameterIndex]) << ", "
                        << asyncIdentity << ", &payload);\n";
                    out << "    if (FAILED(hr)) {\n";
                    out << "        return hr;\n";
                    out << "    }\n";
                    for (size_t i = 1; i < entry.function.parameters.size(); ++i) {
                        const std::string parameterName = effectiveParameterName(entry.function.parameters[i]);
                        out << "    if (!" << parameterName << ") {\n";
                        out << "        return E_POINTER;\n";
                        out << "    }\n";
                        out << "    *" << parameterName << " = payload." << parameterName << ";\n";
                    }
                    out << "    return S_OK;\n";
            } else {
                out << "    return GeneratedAsyncReadNoPayloadResult(" << effectiveParameterName(entry.function.parameters[asyncParameterIndex]) << ", "
                    << asyncIdentity << ");\n";
            }
        } else {
            emitDefaultStubBody(out, entry.function);
        }
        out << "}\n\n";
    }
    return out.str();
}

void writeOutputs(const Config& config,
                  const std::vector<HeaderParseResult>& headers,
                  const std::vector<MappingEntry>& mappings) {
    fs::create_directories(config.outDir);
    writeFile(config.outDir / "gdk_mapping.json", buildManifestJson(headers, mappings));
    writeFile(config.outDir / "gdk_generated.idl", buildIdl(mappings));
    writeFile(config.outDir / "generated_adapter.h", buildAdapterHeader(mappings));
    writeFile(config.outDir / "generated_adapter.cpp", buildAdapterCpp(mappings));
    writeFile(config.outDir / "generated_c_stubs.cpp", buildStubCpp(mappings));
}

Config parseArgs(int argc, char** argv) {
    Config config;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto requireValue = [&](const std::string& flag) -> std::string {
            if (i + 1 >= argc) {
                throw std::runtime_error("missing value for " + flag);
            }
            return argv[++i];
        };
        if (arg == "--include-root") {
            config.includeRoot = requireValue(arg);
        } else if (arg == "--lib") {
            config.libPath = requireValue(arg);
        } else if (arg == "--llvm-bin") {
            config.llvmBin = requireValue(arg);
        } else if (arg == "--out-dir") {
            config.outDir = requireValue(arg);
        } else {
            throw std::runtime_error("unknown argument: " + arg);
        }
    }
    if (config.includeRoot.empty() || config.outDir.empty()) {
        throw std::runtime_error("usage: gdk-com-generator --include-root <dir> --out-dir <dir>");
    }
    return config;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        Config config = parseArgs(argc, argv);
        const fs::path compatHeader = fs::path(GDK_GENERATOR_SOURCE_DIR) / "tools" / "gdk_com_generator" / "include" / "generator_compat.h";

        std::vector<fs::path> headers = discoverHeaders(config.includeRoot);
        std::vector<HeaderParseResult> parsedHeaders;
        std::vector<ApiFunction> functions;

        for (const fs::path& header : headers) {
            HeaderParseResult parsed = parseHeaderWithSyntaxCheck(config, header, compatHeader);
            for (const ApiFunction& fn : parsed.functions) {
                functions.push_back(fn);
            }
            parsedHeaders.push_back(std::move(parsed));
        }

        std::vector<InterfaceCandidate> interfaceCandidates;
        std::vector<MappingEntry> mappings;
        mappings.reserve(functions.size());
        std::unordered_map<std::string, ThunkInfo> thunkInfos =
            inspectThunksBatch(config, interfaceCandidates, functions);
        for (size_t i = 0; i < functions.size(); ++i) {
            const ApiFunction& function = functions[i];
            if (i == 0 || ((i + 1) % 25) == 0 || (i + 1) == functions.size()) {
                std::cerr << "inspecting thunk " << (i + 1) << "/" << functions.size()
                          << ": " << function.name << "\n";
            }
            auto it = thunkInfos.find(function.name);
            mappings.push_back(MappingEntry{
                function,
                it != thunkInfos.end() ? it->second : ThunkInfo{.functionName = function.name}
            });
        }
        resolveAmbiguousThunkMappings(mappings);

        size_t missingThunkCount = 0;
        for (const MappingEntry& entry : mappings) {
            if (!entry.thunk.matched) {
                std::cerr << "missing thunk:" << entry.thunk.functionName << "\n";
                ++missingThunkCount;
            }
        }
        if (missingThunkCount != 0) {
            std::cerr << "warning: failed to match " << missingThunkCount
                      << " HRESULT APIs in the import library\n";
        }

        writeOutputs(config, parsedHeaders, mappings);

        std::cout << "generated " << mappings.size() << " API mappings into " << config.outDir << "\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << "\n";
        return 1;
    }
}
