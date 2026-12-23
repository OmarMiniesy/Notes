#### General Notes

The query language by [[Splunk]], allowing users to search, filter, and manipulate the indexed data.
- Check out [[Handling Data]].

> Searching queries can be concatenated together using the pipe `|`, similar to *KQL (Kusto Query Language)*.

Important documentation links:
- [All Commands](https://help.splunk.com/en/splunk-cloud-platform/search/search-reference/10.3.2512/quick-reference/command-quick-reference)
- [Commands by Category](https://help.splunk.com/en/splunk-cloud-platform/search/search-reference/10.3.2512/quick-reference/commands-by-category)

---
##### Searching

To search for events, the `search` keyword is used. However, the search command is usually implicit and is not written out.
- This is done using the *Searching & Reporting* [[Splunk Application]].

To use SPL to search for data, an **index** must be specified. 
- This can be done using the `index` keyword, and specifying the name of that index between quotes.
- The `main` index is used by default and does not need to be specified.

Boolean operators can be used for more specific queries: `NOT, AND, OR`.
- Wildcards can be used to replace any number of characters: `*`.

This searches in the `main` index for any event that includes the keywords specified in the end.
```SPL
index="main" "data-to-search-for"
```
- Writing text without specifying a field will query all the fields. This is case insensitive.

A *macro* is a placeholder for a more complex search query that can take arguments if variables are needed.
- Macros are created from the settings, and they referenced using the backticks.
```SPL
`macro-name`
```

##### Fields and Comparison Operators

Users can manually define fields to search for, and Splunk can automatically identify data fields like:
- `source`
- `sourcetype`
- `host`
- `eventcode`

There are some default fields that Splunk attaches to all events:
- `source`
- `sourcetype`
- `host`
- `_time`
- `index`

> Fields can also be called [Indexed Fields](https://docs.splunk.com/Splexicon:Indexedfield), and those are stored in Splunk's inverted index, meaning that searches on these fields are faster and consume less resources. There are a set of automatically indexed fields, like `_time`, `host`, `source`, `sourcetype`, and `_raw`.

Fields can be used with comparison operators for more precise searching:
- `=, !=, <, >, <=, >=`.

This searches in the `main` index for events that do not have an `eventcode` equal to 1.
```SPL
index="main" EventCode!=1
```

##### Search Display

The `fields` command can be used to specify which fields to be excluded from the output results.

This command searches in the `main` index only for [[Sysmon]] event logs, and from those events it extracts those with `eventcode` equals to 1. It then displays all fields normally but removes the output field `User`.
```SPL
index="main" sourcetype="WinEventLog:Sysmon" EventCode=1 | fields - User
```

Some other commands to modify the output shape:
- The `table` command is used to present the output in a tabular format.
```SPL
index="main" sourcetype="WinEventLog:Sysmon" EventCode=1 | table _time, host, Image
```
- The `rename` command is used to rename a field in the search results.
```SPL
index="main" sourcetype="WinEventLog:Sysmon" EventCode=1 | rename Image as Process
```

##### Search Output

The `dedup` command can be used to remove duplicate entries based on a given field.
```SPL
index="main" EventCode=1 | dedup Image
```

The `sort` command is used to sort according to a field.
```SPL
index="main" sourcetype="WinEventLog:Sysmon" EventCode=1 
| sort - _time
```
- This works in descending order, that is, the most recent events are shown first.

The `eval` command can be used to create or redefine fields.
```SPL
index="main" sourcetype="WinEventLog:Sysmon" EventCode=1 
| eval Process_Path=lower(Image)
```
- This creates a new field which has the lower-case version of `Image`.

The `dc` function can be used to count the unique number of a certain field.
```SPL
index=main source="WinEventLog:Security" EventCode=4625
| stats values(user) as Users, dc(user) as dc_user by src
```
- This groups by the `src` host the usernames and the distinct count of usernames tried.
- The `values` function outputs all the values found in the filtered events.

> `rex` command can be used to create fields using [[Regular Expressions]]. [Guide on Splunk docs](https://docs.splunk.com/Documentation/Splunk/9.4.2/SearchReference/Rex).

The `stats` command can be used to perform statistical operations, such as counting.
```SPL
index="main" sourcetype="WinEventLog:Sysmon" EventCode=3 | stats count by _time, Image
```
- This will return an extra column called `count`, that counts the number of unique combinations of `_time` and `Image`.
- When using the `stats` with `values`, use the `as` to rename the column to be used in later filters using `where` if they are going to be used again.

> The `chart` command can be used to visualize statistical operations. Instead of `stats`, use `chart`.

##### Shaping Results for Investigations

Data shipped by an Elastic agent (*Winlogbeat*) keeps its nested field names, like `winlog.event_data.TargetUserName` and `event.code`.
- In `eval` and `where`, a field name containing dots or spaces must be wrapped in single quotes (`'event.code'`). Double quotes make it a string literal, so the comparison silently never matches.

`rename` accepts wildcards, which flattens all the nested names at once:
```spl
| rename winlog.event_data.* AS *
```
- After this, `winlog.event_data.TargetUserName` is just `TargetUserName`.

> `stats count(field)` counts the events where the field exists, not its unique values. Use `dc(field)` for a distinct count, e.g. how many different usernames one IP tried.

`coalesce` returns the first non-null value, which merges fields that mean the same thing across event types:
```spl
| eval Image=coalesce(Image, SourceImage), ProcessId=coalesce(ProcessId, SourceProcessId)
```
- [[Sysmon]] Event ID 10 names its actor `SourceImage` while other events use `Image`. After this, one column covers both.

`case` returns the value of the first condition that is true, which collapses many event-specific fields into one readable column:
```spl
| eval detail=case(
    'event.code'="1",  "CMD: ".CommandLine,
    'event.code'="3",  "NET: ".DestinationIp.":".DestinationPort,
    'event.code'="11", "FILE: ".TargetFilename)
```
- `.` concatenates strings.
- Events that match no condition get a null `detail`.

`replace` does a regex substitution. This strips the directory from a path to keep only the executable name:
```spl
| eval Image=replace(Image, "^.*\\\\", "")
```
- `\\\\` in an SPL string becomes the regex `\\`, which matches one literal backslash. The greedy `.*` consumes everything up to the last one.

Time can be bounded in the search itself with absolute timestamps:
```spl
index=main earliest="09/09/2024:17:00:21" latest="09/09/2024:18:00:00"
```
- The format is `%m/%d/%Y:%H:%M:%S`, applied to `_time` in the user's timezone.

> `sort` returns at most 10,000 rows by default. `sort 0 <field>` removes the limit, which matters for timelines.

---
