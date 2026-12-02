pipeline {
    agent { label 'java17' }

    parameters {
        choice(name: 'MODULE', choices: ['root', 'vmd', 'vehicle-common', 'fota', 'vagw', 'keyprov', 'rvo'], description: 'Module to build: root=publish parent pom only, others=parent+module')
    }

    environment {
        REPO_URL = "http://${env.MAVEN_URL}/repository/maven-snapshots/"
        REPO_ID = "snapshots"
    }

    tools {
        jdk   'temurin-17'
        maven 'M3'
    }

    stages {
        stage('Build and Deploy') {
            steps {
                script {
                    def module = params.MODULE
                    if (module == 'root') {
                        sh '''
                            echo '============================== Publish Root POM =============================='
                            mvn clean deploy -N -DaltDeploymentRepository=${REPO_ID}::default::${REPO_URL}
                        '''
                    } else {
                        sh """
                            echo '============================== Build and Deploy =============================='
                            echo "Building module: iov-cloud-proto-${module}"
                            mvn clean deploy -pl iov-cloud-proto-${module} -am -DaltDeploymentRepository=${REPO_ID}::default::${REPO_URL}
                        """
                    }
                }
            }
        }
    }
}