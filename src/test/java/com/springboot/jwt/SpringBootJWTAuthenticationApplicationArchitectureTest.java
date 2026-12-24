package com.springboot.jwt;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.library.Architectures;
import static com.tngtech.archunit.library.Architectures.layeredArchitecture;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SpringBootJWTAuthenticationApplicationArchitectureTest {

    @Test
    void givenControllerClasses_ShouldDependOnClassesInSecurityPackageClassesOnly(){
        JavaClasses javaClasses = new ClassFileImporter().importPackages("com.springboot.jwt");

        ArchRule archRule = classes()
                            .that()
                            .resideInAPackage("..controller..")
                            .should().onlyDependOnClassesThat()
                            .resideInAPackage("..security..");

        assertThrows(AssertionError.class, ()->archRule.check(javaClasses));
    }

    @Test
    void givenServiceClasses_ShouldDependOnRepositoryClassesOnly(){
        JavaClasses javaClasses = new ClassFileImporter().importPackages("com.springboot.jwt");

        ArchRule archRule = classes()
                .that()
                .resideInAPackage("..services..")
                .should().onlyDependOnClassesThat()
                .resideInAPackage("..repository..");
        assertThrows(AssertionError.class, ()->archRule.check(javaClasses));
    }

    @Test
    void givenControllerLayerClasses_thenCheckWithFrameworkDependenciesSuccess() {
        JavaClasses javaClasses = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages("com.springboot.jwt");

        ArchRule archRule = classes()
                .that()
                .resideInAPackage("..controller..")
                .should().onlyDependOnClassesThat()
                .resideInAnyPackage("..services..", "..repository..","..security..","..payloads..","..models..","..exception..","org.slf4j..","java..", "jakarta..", "org.springframework..");

        archRule.check(javaClasses);
    }

    @Test
    void givenApplicationClasses_thenNoLayerViolationsShouldExist() {

        JavaClasses javaClasses = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages("com.springboot.jwt");

        Architectures.LayeredArchitecture arch = layeredArchitecture().consideringAllDependencies()
                // Define layers
                .layer("Controller").definedBy("..controller..")
                .layer("Security").definedBy("..security..")
                .layer("Service").definedBy("..services..")
                .layer("Repository").definedBy("..repository..")
                // Add constraints
                .whereLayer("Controller").mayNotBeAccessedByAnyLayer()
                .whereLayer("Security").mayOnlyBeAccessedByLayers("Controller")
                .whereLayer("Service").mayOnlyBeAccessedByLayers("Controller", "Security")
                .whereLayer("Repository").mayOnlyBeAccessedByLayers("Service");

        arch.check(javaClasses);
    }


}
