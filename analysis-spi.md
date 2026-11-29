I want to design a second SPI , similar to data providers. 

## Objective

The objective of this SPI is that plugins can provide analyses of the loaded SBOM.
This is used by sbomble to provide APIs to be used by the UI. 


## SPI

`io.sbomble.spi.Analysis extends io.sbomble.spi.Service` , this is a Java interface, implementations are provided via the service loader.


```java
interface io.sbomble.spi.Analysis extends io.sbomble.spi.Service {
	// return a stringified form schema in https://json-schema.org/
	public String getFormSchema();
	
	// return a stringified report in markdown format, the input is a map 
	// that encodes a form using keys and values as defined by the form schema
	// the values of the map can be flat (strings, booleans, numeric), lists or map
	public String getAnalysisReport(Map<String,Object>); 
}
```

## APIs 

1. `GET analysis/<analysis-id>/form` retrieve configuration options for a given analysis (plugin), using a suitable format (parameter name and type) that can be used to build simple client side web forms to configure the analysis on-the-fly
2. `GET analysis/<analysis-id>/<URL-encoded-form>` an actual analysis endpoint for each analysis (plugin) that takes the actual form instantiating the form 
3. `GET analyses` lists the metadata (id, version) of available analysis plugibs as a JSON array



## Dependency Management

### Service Versioning

All service providers (plugins) for the services defined by interfaces in `io.sbomble.spi` have a version. 

This is a record with three int fields:

```java
public record Version (int major, int minor, int patch) {}
```

A method `io.sbomble.spi.Service::getVersion` returning an instance of `Version` will be added.


### Dependency Declaration

Analysis plugins may declare dependencies to other plugins. 
The use case is analyses plugins can use data provided by data provider plugins.
Dependencies are declared as follows: 

```java
Map<String,Predicate<Version>> getDependencies()
```

The keys in this map are service ids, the values version constraints. 



## The Services Registry

This class `io.sbomble.spi.Services` provides a central place to obtain plugins. 

A method `List<Analysis> analysisProviders()` will be added to retrieve available data providers. This list only includes analysis plugins for which dependencies are satisfied. 

To check whether dependencies are satisfied, the following algorithm is applied to all keys in the map returned by `getDependencies`:

1. for each  key, check whether there is a plugin with this id
2. obtain the version constraints for this key from the map
3. obtain the version of the plugin 
4. apply the version constrain to this version
5. if this results in true, then the version constraint is satisfied, otherwise it is violated



## The UI

The UI will have a UI element like a UI box to launch analysis.









