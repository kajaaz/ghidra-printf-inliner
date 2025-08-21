#!/bin/bash

# Simple compilation script for the Ghidra String Inliner Plugin
# This bypasses complex Gradle dependency resolution

set -e

echo "🔨 Building Ghidra String Inliner Plugin..."

# Set Java 21 environment
export PATH="/usr/lib/jvm/java-21-openjdk-amd64/bin:$PATH"
export JAVA_HOME="/usr/lib/jvm/java-21-openjdk-amd64"

# Check Java version
echo "📋 Using Java version:"
java -version

# Set Ghidra path
GHIDRA_DIR="/home/kgorna/ghidra_11.4.1_PUBLIC"

if [ ! -d "$GHIDRA_DIR" ]; then
    echo "❌ Error: Ghidra directory not found at $GHIDRA_DIR"
    exit 1
fi

# Create build directories
mkdir -p build/classes
mkdir -p build/jar
mkdir -p dist

echo "📦 Compiling Java sources..."

# Build comprehensive classpath from Ghidra JARs
echo "🔍 Finding Ghidra JAR files..."
CLASSPATH=""

# Add all Framework JARs
for jar in $(find "$GHIDRA_DIR/Ghidra/Framework" -name "*.jar" 2>/dev/null); do
    CLASSPATH="$CLASSPATH:$jar"
done

# Add all Features JARs  
for jar in $(find "$GHIDRA_DIR/Ghidra/Features" -name "*.jar" 2>/dev/null); do
    CLASSPATH="$CLASSPATH:$jar"
done

# Add Processors JARs
for jar in $(find "$GHIDRA_DIR/Ghidra/Processors" -name "*.jar" 2>/dev/null); do
    CLASSPATH="$CLASSPATH:$jar"
done

echo "📚 Added $(echo $CLASSPATH | tr ':' '\n' | grep -c '\.jar') JAR files to classpath"

# Compile all Java sources
JAVA_SOURCES=$(find src/main/java -name "*.java")
javac -cp "$CLASSPATH" -d build/classes $JAVA_SOURCES

if [ $? -eq 0 ]; then
    echo "✅ Compilation successful!"
    
    # Copy resources to build directory
    echo "📋 Copying resources..."
    if [ -d "src/main/resources" ]; then
        cp -r src/main/resources/* build/classes/
        echo "✅ Resources copied"
    else
        echo "⚠️  No resources directory found"
    fi
    
    # Create JAR
    echo "📦 Creating plugin JAR..."
    cd build/classes
    jar cf ../jar/StringInliner.jar stringinliner/*.class META-INF/
    cd ../..
    
    # Create proper Ghidra extension layout: <Name>/{extension.properties, Module.manifest, lib/*.jar}
    echo "📦 Creating extension package..."
    EXT_NAME="StringInlinerV2"  # must match 'name' in extension.properties
    EXT_DIR="dist/$EXT_NAME"
    rm -rf "$EXT_DIR"
    mkdir -p "$EXT_DIR/lib"
    
    cp build/jar/StringInliner.jar "$EXT_DIR/lib/${EXT_NAME}.jar"
    cp Module.manifest extension.properties "$EXT_DIR/"
    cp LICENSE README.md "$EXT_DIR/"
    
    (cd dist && zip -r "${EXT_NAME}.zip" "$EXT_NAME")
    
    echo "🎉 Plugin built successfully!"
    echo "📍 Extension package: dist/${EXT_NAME}.zip"
    
    echo ""
    echo "📝 Installation instructions:"
    echo "1. Open Ghidra"
    echo "2. Go to File → Install Extensions"
    echo "3. Select dist/${EXT_NAME}.zip"
    echo "4. Restart Ghidra"
    echo "5. Enable plugin: File → Configure → Plugins → Search 'StringInliner'"
    
else
    echo "❌ Compilation failed!"
    exit 1
fi
